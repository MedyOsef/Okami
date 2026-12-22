"""
Pont Python → cœur Rust (okami.core.rust_core) et validation croisée.

Les tests qui lancent le binaire ``okami-core`` sont ignorés s'il n'est pas
compilé (``cargo build --release`` dans ``core-rs/``) ou pointé par
``OKAMI_CORE_BIN``. Ceux qui n'en ont pas besoin tournent toujours.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether, wrpcap
from scapy.utils import PcapReader

from okami.core.replay import ReplayAlert, ReplayReport, replay_packets
from okami.core.rust_core import (
    LiveSession,
    RustAlert,
    RustCoreError,
    RustReport,
    compare_reports,
    find_core_binary,
    list_interfaces,
    normalize_message,
    python_alert_kind,
    replay_file,
    replay_pcap,
    run_pcap,
    stream_live,
    to_replay_report,
)
from okami.detection.rules import RuleSet

ROOT = Path(__file__).resolve().parent.parent
BINARY = find_core_binary()
requires_rust = pytest.mark.skipif(
    BINARY is None, reason="binaire okami-core non compilé"
)


def _find_loopback() -> str | None:
    """Interface loopback si le binaire est compilé avec la feature ``live``."""
    if BINARY is None:
        return None
    try:
        interfaces = list_interfaces(binary=BINARY)
    except RustCoreError:
        return None
    for name, _description in interfaces:
        low = name.lower()
        if "loopback" in low:
            return name
    for name, _description in interfaces:
        if name.lower() == "lo":
            return name
    return None


LIVE_IFACE = _find_loopback()
requires_live = pytest.mark.skipif(
    LIVE_IFACE is None,
    reason="capture live indisponible (feature live ou Npcap/libpcap)",
)

BASE = 1_700_000_000.0
LOCAL = "10.0.0.5"
ALL_KINDS = {
    "scan_syn", "scan_fin", "scan_null", "scan_xmas", "udp_scan",
    "icmp_sweep", "arp_recon", "port0", "syn_flood", "udp_flood",
    "icmp_flood", "desync_flags", "desync_ack",
}


def _frame(l3, ts: float):
    pkt = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01") / l3
    pkt.time = ts
    return pkt


def build_corpus():
    """Capture synthétique couvrant les 13 types d'alertes + trafic sain.

    Une source distincte par scénario (pas d'interférence de cooldown), un
    handshake légitime au début, et une source locale à exclure.
    """
    packets = []

    def tcp(src, dst, sport, dport, flags, ts):
        packets.append(_frame(
            IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags),
            ts,
        ))

    def udp(src, dst, sport, dport, ts):
        packets.append(_frame(
            IP(src=src, dst=dst) / UDP(sport=sport, dport=dport), ts,
        ))

    def icmp(src, dst, ts):
        packets.append(_frame(
            IP(src=src, dst=dst) / ICMP(type=8), ts,
        ))

    def arp(src, dst, ts):
        packets.append(_frame(ARP(op=1, psrc=src, pdst=dst), ts))

    # Handshake légitime à t0 (démarre le délai de grâce ACK).
    tcp("10.0.0.1", "10.0.0.2", 40000, 80, "S", BASE)
    tcp("10.0.0.2", "10.0.0.1", 80, 40000, "SA", BASE + 0.01)
    tcp("10.0.0.1", "10.0.0.2", 40000, 80, "A", BASE + 0.02)
    tcp("10.0.0.1", "10.0.0.2", 40000, 80, "FA", BASE + 0.03)

    # Scans TCP.
    for i in range(20):
        tcp("203.0.113.7", "198.51.100.9", 40000 + i, 1000 + i, "S", BASE + 1 + i * 0.01)
    for i in range(5):
        tcp("203.0.113.8", "198.51.100.9", 40000 + i, 80, "F", BASE + 2 + i * 0.01)
    for i in range(5):
        tcp("203.0.113.9", "198.51.100.9", 40000 + i, 80, 0, BASE + 3 + i * 0.01)
    for i in range(5):
        tcp("203.0.113.10", "198.51.100.9", 40000 + i, 80, 0x29, BASE + 4 + i * 0.01)

    # Reconnaissance.
    for i in range(10):
        udp("203.0.113.11", "198.51.100.9", 44000, 1000 + i, BASE + 5 + i * 0.01)
    for i in range(10):
        icmp("203.0.113.12", f"10.0.1.{i + 1}", BASE + 6 + i * 0.01)
    for i in range(10):
        arp("203.0.113.13", f"10.0.2.{i + 1}", BASE + 7 + i * 0.01)
    for i in range(5):
        tcp("203.0.113.14", "198.51.100.9", 45000 + i, 0, "S", BASE + 8 + i * 0.01)

    # Rafales.
    for i in range(100):
        tcp("203.0.113.15", "198.51.100.15", 46000, 80, "S", BASE + 9 + i * 0.004)
    for i in range(1000):
        udp("203.0.113.16", "198.51.100.16", 47000, 53, BASE + 10 + i * 0.0005)
    for i in range(100):
        icmp("203.0.113.17", "198.51.100.17", BASE + 12 + i * 0.005)

    # Désynchronisation TCP : drapeaux invalides puis ACK hors connexion
    # après le délai de grâce de 30 s.
    tcp("203.0.113.18", "198.51.100.18", 48000, 80, 0x03, BASE + 13)
    for i in range(10):
        tcp("203.0.113.19", "198.51.100.19", 50000 + i, 80, "A", BASE + 40 + i * 0.01)

    # Scan d'une source locale : exclu des deux côtés.
    for i in range(25):
        tcp(LOCAL, "10.0.0.9", 41000 + i, 80, "S", BASE + 14 + i * 0.01)
    return packets


def _write_corpus(tmp_path: Path) -> Path:
    path = tmp_path / "corpus.pcap"
    wrpcap(str(path), build_corpus())
    return path


def _small_scan(tmp_path: Path, count: int = 3) -> Path:
    path = tmp_path / "petit.pcap"
    packets = []
    for i in range(count):
        pkt = _frame(
            IP(src="203.0.113.7", dst="198.51.100.9")
            / TCP(sport=40000 + i, dport=80, flags="S"),
            BASE + i * 0.01,
        )
        packets.append(pkt)
    wrpcap(str(path), packets)
    return path


def test_compare_reports_et_normalisation_des_messages():
    py_report = ReplayReport(
        packets=2,
        alerts=[ReplayAlert(
            1.0, "203.0.113.7", "198.51.100.9",
            "[ALERTE] Scan SYN détecté de 203.0.113.7 "
            "et signalé 01/01/2024 00:00:00",
        )],
    )
    rust_report = RustReport(
        packets=2,
        alerts=[RustAlert(
            1.0, "scan_syn", "203.0.113.7", "198.51.100.9",
            "[ALERTE] Scan SYN détecté de 203.0.113.7 "
            "et signalé 2024-01-01 00:00:00 UTC",
        )],
    )
    assert python_alert_kind(py_report.alerts[0].message) == "scan_syn"
    assert normalize_message(py_report.alerts[0].message) == (
        "[ALERTE] Scan SYN détecté de 203.0.113.7 et signalé <ts>"
    )
    assert compare_reports(py_report, rust_report) == []

    rust_report.alerts[0].kind = "scan_fin"
    diffs = compare_reports(py_report, rust_report)
    assert diffs and "scan_syn" in diffs[0]

    rust_report.alerts[0].kind = "scan_syn"
    rust_report.alerts[0].ts = 5.0
    assert any("horodatage" in d for d in compare_reports(py_report, rust_report))
    rust_report.alerts[0].ts = 1.0
    rust_report.packets = 3
    assert any("paquets" in d for d in compare_reports(py_report, rust_report))


def test_run_pcap_binaire_absent(tmp_path):
    with pytest.raises(RustCoreError, match="introuvable"):
        run_pcap(
            tmp_path / "x.pcap",
            binary=tmp_path / "okami-core-qui-nexiste-pas",
        )
    with pytest.raises(RustCoreError, match="introuvable"):
        list_interfaces(binary=tmp_path / "okami-core-qui-nexiste-pas")
    with pytest.raises(RustCoreError, match="introuvable"):
        stream_live(
            "lo", binary=tmp_path / "okami-core-qui-nexiste-pas",
        )


@requires_rust
def test_replay_file_choisit_le_moteur_et_replie(tmp_path, monkeypatch):
    monkeypatch.delenv("OKAMI_CONF", raising=False)
    path = _write_corpus(tmp_path)
    rules = RuleSet()

    rust_report, rust_engine = replay_file(
        path, rules=rules, local_srcs=[LOCAL], binary=BINARY,
    )
    assert rust_engine == "rust"
    assert rust_report.packets == 1310

    # Binaire absent : repli sur le moteur Python, mêmes alertes.
    py_report, py_engine = replay_file(
        path, rules=rules, local_srcs=[LOCAL],
        binary=tmp_path / "okami-core-qui-nexiste-pas",
    )
    assert py_engine == "python"
    assert compare_reports(py_report, run_pcap(
        path, local_srcs=[LOCAL], binary=BINARY,
    )) == []

    # L'IA reste côté Python même quand le binaire est présent.
    ml_report, ml_engine = replay_file(
        path, rules=rules, local_srcs=[LOCAL], use_ml=True, binary=BINARY,
    )
    assert ml_engine == "python"
    assert ml_report.packets == py_report.packets == rust_report.packets


class _FakeProc:
    """Faux sous-processus ``okami-core`` pour tester le protocole JSONL."""

    def __init__(self, lines, stderr=(), returncode=0):
        self.stdout = list(lines)
        self.stderr = list(stderr)
        self.returncode = returncode
        self.pid = 4242
        self.signals: list[object] = []
        self.killed = False

    def wait(self, timeout=None):
        return self.returncode

    def poll(self):
        return None if self.killed else self.returncode

    def send_signal(self, sig):
        self.signals.append(sig)

    def terminate(self):
        self.killed = True
        self.returncode = -15

    def kill(self):
        self.killed = True
        self.returncode = -9


def _fake_session(monkeypatch, tmp_path, proc, **kwargs):
    exe = tmp_path / "okami-core"
    exe.write_text("", encoding="utf-8")
    captured = {}

    def fake_popen(args, **popen_kwargs):
        captured["args"] = list(args)
        captured["kwargs"] = popen_kwargs
        return proc

    monkeypatch.setattr("okami.core.rust_core.subprocess.Popen", fake_popen)
    return LiveSession("127.0.0.1", binary=exe, **kwargs), captured


def test_live_session_decode_les_alertes_en_streaming(monkeypatch, tmp_path):
    proc = _FakeProc(
        lines=[
            '{"type":"alert","ts":1.5,"kind":"udp_scan","src":"203.0.113.1",'
            '"dst":"10.0.0.2","message":"[ALERTE] Scan UDP"}\n',
            '{"type":"alert","ts":2.0,"kind":"scan_syn","src":"203.0.113.9",'
            '"dst":"10.0.0.2","message":"[ALERTE] Scan SYN"}\n',
            '{"type":"summary","packets":7,"received":9,"dropped":1}\n',
        ],
        stderr=["okami-core : capture sur 127.0.0.1\n"],
    )
    session, captured = _fake_session(
        monkeypatch, tmp_path, proc,
        bpf="udp portrange 40000-40010", promisc=True, count=20,
        local_srcs=["10.0.0.5"], conf_path="okami.conf",
    )
    seen: list[RustAlert] = []
    report = session.wait(on_alert=seen.append)
    assert [a.kind for a in seen] == ["udp_scan", "scan_syn"]
    assert report.alerts == seen
    assert report.packets == 7
    assert report.summary["received"] == 9
    args = captured["args"]
    assert "--iface" in args and "--jsonl" in args
    assert "--promisc" in args
    assert args[args.index("--bpf") + 1] == "udp portrange 40000-40010"
    assert args[args.index("--count") + 1] == "20"
    assert args[args.index("--conf") + 1] == "okami.conf"
    assert args[args.index("--local") + 1] == "10.0.0.5"


def test_live_session_erreur_du_coeur_et_compteur_invalide(monkeypatch, tmp_path):
    proc = _FakeProc(
        lines=[], stderr=["erreur : interface inconnue\n"], returncode=1,
    )
    session, _ = _fake_session(monkeypatch, tmp_path, proc)
    with pytest.raises(RustCoreError, match="interface inconnue"):
        session.wait()

    with pytest.raises(RustCoreError, match=">= 1"):
        LiveSession(
            "lo", count=0, binary=tmp_path / "okami-core",
        )


def test_live_session_ligne_illisible(monkeypatch, tmp_path):
    proc = _FakeProc(
        lines=["pas du json\n", '{"type":"summary","packets":0}\n'],
    )
    session, _ = _fake_session(monkeypatch, tmp_path, proc)
    with pytest.raises(RustCoreError, match="illisible"):
        session.wait()


@requires_live
def test_stream_live_loopback_detecte_un_scan_udp():
    from scapy.all import send

    assert LIVE_IFACE is not None
    alerts: list[RustAlert] = []
    stop = threading.Event()
    result: dict[str, object] = {}

    def worker() -> None:
        try:
            result["report"] = stream_live(
                LIVE_IFACE, bpf="udp portrange 40000-40020",
                on_alert=alerts.append, stop_event=stop, binary=BINARY,
            )
        except Exception as exc:  # remonté à l'assertion
            result["error"] = exc

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    try:
        time.sleep(0.8)
        for i in range(12):
            send(
                IP(src="127.0.0.1", dst="127.0.0.1")
                / UDP(sport=45000, dport=40000 + i),
                verbose=False,
            )
        deadline = time.monotonic() + 4.0
        while not alerts and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        stop.set()
        thread.join(timeout=10)
    assert "error" not in result, result.get("error")
    assert alerts, "aucune alerte reçue du cœur Rust"
    assert any(a.kind == "udp_scan" for a in alerts)
    report = result.get("report")
    assert isinstance(report, RustReport)
    assert "received" in report.summary
    assert "dropped" in report.summary


@requires_rust
def test_alertes_identiques_sur_les_treize_regles(tmp_path, monkeypatch):
    monkeypatch.delenv("OKAMI_CONF", raising=False)
    path = _write_corpus(tmp_path)
    with PcapReader(str(path)) as reader:
        py_report = replay_packets(
            reader, rules=RuleSet(), local_srcs={LOCAL},
        )
    rust_report = run_pcap(path, local_srcs=[LOCAL], binary=BINARY)

    assert compare_reports(py_report, rust_report) == []
    assert {a.kind for a in rust_report.alerts} == ALL_KINDS
    # La source locale n'apparaît dans aucune alerte.
    assert all(LOCAL not in (a.src, a.dst) for a in rust_report.alerts)

    converted = to_replay_report(rust_report, rules=RuleSet())
    assert converted.packets == py_report.packets
    assert converted.first_at == pytest.approx(py_report.first_at, abs=1e-3)
    assert converted.last_at == pytest.approx(py_report.last_at, abs=1e-3)
    assert converted.top_sources == py_report.top_sources

    via_helper = replay_pcap(path, rules=RuleSet(), local_srcs=[LOCAL], binary=BINARY)
    assert len(via_helper.alerts) == len(py_report.alerts)


@requires_rust
def test_conf_personnalisee_meme_resultat(tmp_path, monkeypatch):
    monkeypatch.delenv("OKAMI_CONF", raising=False)
    path = _small_scan(tmp_path, count=3)
    conf = tmp_path / "okami.conf"
    conf.write_text(
        "[Rules]\nwindow = 5.0\nsyn_threshold = 3\ndesync_ack_grace = 0\n",
        encoding="utf-8",
    )
    rules = RuleSet(window=5.0, syn_threshold=3, desync_ack_grace=0.0)

    with PcapReader(str(path)) as reader:
        py_report = replay_packets(reader, rules=rules)
    rust_default = run_pcap(path, binary=BINARY)
    rust_conf = run_pcap(path, conf_path=conf, binary=BINARY)

    assert compare_reports(py_report, rust_conf) == []
    assert any(a.kind == "scan_syn" for a in rust_conf.alerts)
    assert not rust_default.alerts  # seuil par défaut (20) non atteint


@requires_rust
def test_limite_de_paquets_et_source_locale(tmp_path, monkeypatch):
    monkeypatch.delenv("OKAMI_CONF", raising=False)
    path = _write_corpus(tmp_path)

    limited = run_pcap(path, max_packets=5, binary=BINARY)
    assert limited.packets == 5
    assert limited.alerts == []
    assert limited.summary.get("first_at") is not None

    local_scan = tmp_path / "local.pcap"
    packets = [
        _frame(
            IP(src=LOCAL, dst="10.0.0.9")
            / TCP(sport=41000 + i, dport=80, flags="S"),
            BASE + i * 0.01,
        )
        for i in range(25)
    ]
    wrpcap(str(local_scan), packets)
    assert run_pcap(local_scan, binary=BINARY).alerts
    assert run_pcap(local_scan, local_srcs=[LOCAL], binary=BINARY).alerts == []


@requires_rust
def test_run_pcap_capture_invalide(tmp_path):
    bad = tmp_path / "invalide.pcap"
    bad.write_bytes(b"ceci n'est pas un pcap")
    with pytest.raises(RustCoreError) as excinfo:
        run_pcap(bad, binary=BINARY)
    assert str(excinfo.value).strip()


@requires_rust
def test_scripts_compare_cores_et_replay_rust(tmp_path):
    path = _write_corpus(tmp_path)
    env = {k: v for k, v in os.environ.items()
           if k not in ("OKAMI_CONF", "OKAMI_CORE_BIN")}
    env["PYTHONIOENCODING"] = "utf-8"
    # La config du dépôt (okami.conf) peut être absente ou personnalisée :
    # les deux moteurs reçoivent le même fichier.
    compare = subprocess.run(
        [sys.executable, str(ROOT / "compare_cores.py"), str(path),
         "--local-ip", LOCAL],
        capture_output=True, text=True, encoding="utf-8", env=env, check=False,
    )
    assert compare.returncode == 0, compare.stdout + compare.stderr
    assert "Alertes identiques" in compare.stdout

    json_out = tmp_path / "rapport.json"
    replay = subprocess.run(
        [sys.executable, str(ROOT / "replay_pcap.py"), str(path),
         "--engine", "rust", "--local-ip", LOCAL, "--json", str(json_out)],
        capture_output=True, text=True, encoding="utf-8", env=env, check=False,
    )
    assert replay.returncode == 0, replay.stdout + replay.stderr
    assert "cœur Rust" in replay.stdout
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["packets"] == 1310
    assert data["alerts"]
    assert data["ml_detections"] == 0

    refuse = subprocess.run(
        [sys.executable, str(ROOT / "replay_pcap.py"), str(path),
         "--engine", "rust", "--ml"],
        capture_output=True, text=True, encoding="utf-8", env=env, check=False,
    )
    assert refuse.returncode == 2
    assert "moteur Python" in refuse.stdout
