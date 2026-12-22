"""
Pont Python → cœur Rust ``okami-core`` (phase 3).

Le binaire est lancé en **sous-processus** et sa sortie JSONL est relue en
Python : aucune extension native à compiler, et si le binaire manque
l'appelant garde son moteur Python (``replay_packets``). Le contrat entre
les deux côtés est la ligne JSONL documentée dans ``core-rs/README.md``.

Recherche du binaire (:func:`find_core_binary`) :

1. ``OKAMI_CORE_BIN`` (chemin explicite) ;
2. ``core-rs/target/release/okami-core(.exe)`` puis ``debug`` dans le dépôt ;
3. ``okami-core`` dans le ``PATH``.

:func:`compare_reports` sert à la validation croisée : mêmes alertes
(type, source, destination, horodatage, message) des deux côtés sur une
même capture. :func:`replay_file` choisit le meilleur moteur de rejeu
(Rust si compilé et sans IA, sinon Python, avec repli en cas d'échec).

En live, :class:`LiveSession` / :func:`stream_live` lancent
``okami-core --iface ... --jsonl`` et délivrent les alertes au fil de
l'eau via un callback, avec arrêt propre (Ctrl+Break côté Windows, SIGINT
côté Unix) ; :func:`list_interfaces` liste les interfaces capturables.
"""
from __future__ import annotations

import json
import os
import queue
import re
import shutil
import signal
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from itertools import zip_longest
from pathlib import Path
from typing import Any

from ..detection.rules import DEFAULT_RULES, RuleSet
from ..detection.score import AttackerScore
from .replay import ReplayAlert, ReplayReport, replay_packets

_BINARY_NAME = "okami-core.exe" if os.name == "nt" else "okami-core"

#: Marqueurs des messages Python → type machine stable du cœur Rust.
_KIND_MARKERS: tuple[tuple[str, str], ...] = (
    ("Scan SYN", "scan_syn"),
    ("Scan FIN", "scan_fin"),
    ("Scan NULL", "scan_null"),
    ("Scan XMAS", "scan_xmas"),
    ("Scan UDP", "udp_scan"),
    ("Balayage ICMP", "icmp_sweep"),
    ("Découverte ARP", "arp_recon"),
    ("Probe port 0", "port0"),
    ("SYN flood", "syn_flood"),
    ("UDP flood", "udp_flood"),
    ("ICMP flood", "icmp_flood"),
    ("Drapeaux TCP invalides", "desync_flags"),
    ("ACK hors connexion", "desync_ack"),
)

# Horodatage local Python (JJ/MM/AAAA HH:MM:SS) ou UTC Rust
# (AAAA-MM-JJ HH:MM:SS UTC), normalisé avant comparaison des messages.
_TIMESTAMP_RE = re.compile(
    r"\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2}"
    r"|\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC"
)


class RustCoreError(RuntimeError):
    """Échec du cœur Rust (binaire absent, code de sortie, JSONL illisible)."""


@dataclass
class RustAlert:
    """Une alerte produite par le cœur Rust (ligne ``type=alert``)."""

    ts: float
    kind: str
    src: str | None
    dst: str | None
    message: str


@dataclass
class RustReport:
    """Résultat d'un rejeu par le cœur Rust."""

    packets: int = 0
    alerts: list[RustAlert] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)


def _repo_binary_paths() -> list[Path]:
    repo = Path(__file__).resolve().parents[2]
    target = repo / "core-rs" / "target"
    return [
        target / "release" / _BINARY_NAME,
        target / "debug" / _BINARY_NAME,
    ]


def find_core_binary() -> Path | None:
    """Chemin du binaire ``okami-core``, ou ``None`` s'il n'est pas là."""
    override = os.environ.get("OKAMI_CORE_BIN", "").strip()
    if override:
        path = Path(override).expanduser()
        return path if path.is_file() else None
    for candidate in _repo_binary_paths():
        if candidate.is_file():
            return candidate
    found = shutil.which("okami-core")
    return Path(found) if found else None


def core_available() -> bool:
    """Vrai si le cœur Rust est trouvable et exécutable par le pont."""
    return find_core_binary() is not None


def _resolve_binary(binary: str | Path | None) -> Path:
    exe = Path(binary) if binary is not None else find_core_binary()
    if exe is None or not exe.is_file():
        raise RustCoreError(
            "binaire okami-core introuvable "
            "(OKAMI_CORE_BIN ou `cargo build --release` dans core-rs)"
        )
    return exe


def _parse_item(line: str) -> dict[str, Any]:
    """Une ligne JSONL -> objet, avec des erreurs explicites."""
    try:
        item = json.loads(line)
    except json.JSONDecodeError as exc:
        raise RustCoreError(f"sortie JSONL illisible : {line[:120]}") from exc
    if not isinstance(item, dict):
        raise RustCoreError(f"objet JSONL inattendu : {line[:120]}")
    return item


def _alert_from_item(item: dict[str, Any]) -> RustAlert:
    return RustAlert(
        ts=float(item.get("ts", 0.0)),
        kind=str(item.get("kind", "")),
        src=item.get("src"),
        dst=item.get("dst"),
        message=str(item.get("message", "")),
    )


def run_pcap(
    pcap_path: str | Path,
    *,
    local_srcs: Iterable[str] = (),
    max_packets: int | None = None,
    conf_path: str | Path | None = None,
    binary: str | Path | None = None,
    timeout: float = 120.0,
) -> RustReport:
    """Lance ``okami-core --pcap ... --jsonl`` et relit sa sortie.

    ``conf_path`` transmet ``--conf`` au binaire (seuils de la section
    ``[Rules]``) ; sans lui, le binaire suit son propre défaut
    (``$OKAMI_CONF`` ou valeurs par défaut).

    Lève :class:`RustCoreError` si le binaire manque, échoue ou produit une
    sortie illisible.
    """
    exe = _resolve_binary(binary)
    args = [str(exe), "--pcap", str(pcap_path), "--jsonl"]
    if conf_path is not None:
        args += ["--conf", str(conf_path)]
    if max_packets is not None:
        args += ["--limit", str(max_packets)]
    for ip in local_srcs:
        args += ["--local", str(ip)]
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RustCoreError(f"exécution impossible : {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"code {proc.returncode}"
        raise RustCoreError(detail)

    report = RustReport()
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        item = _parse_item(line)
        kind = item.get("type")
        if kind == "alert":
            report.alerts.append(_alert_from_item(item))
        elif kind == "summary":
            report.summary = item
            report.packets = int(item.get("packets", 0))
    if not report.summary:
        raise RustCoreError("résumé absent de la sortie du cœur Rust")
    return report


def to_replay_report(rust: RustReport, rules: RuleSet = DEFAULT_RULES) -> ReplayReport:
    """Convertit un :class:`RustReport` en :class:`ReplayReport` Python.

    Les alertes gardent leur horodatage et leur message ; le top des
    sources suspectes est recalculé avec ``AttackerScore`` comme dans
    ``replay_packets``.
    """
    report = ReplayReport(packets=rust.packets)
    summary = rust.summary
    first = summary.get("first_at")
    last = summary.get("last_at")
    report.first_at = float(first) if first is not None else None
    report.last_at = float(last) if last is not None else None
    score = AttackerScore(rules)
    for alert in rust.alerts:
        src = alert.src or ""
        dst = alert.dst or ""
        report.alerts.append(ReplayAlert(
            at=alert.ts, src_ip=src, dst_ip=dst,
            message=alert.message, kind="rule",
        ))
        score.credit(src, alert.ts)
    if report.last_at is not None:
        report.top_sources = score.top(report.last_at, limit=10)
    return report


def replay_pcap(
    pcap_path: str | Path,
    *,
    rules: RuleSet = DEFAULT_RULES,
    local_srcs: Iterable[str] = (),
    max_packets: int | None = None,
    conf_path: str | Path | None = None,
    binary: str | Path | None = None,
    timeout: float = 120.0,
) -> ReplayReport:
    """Rejoue une capture par le cœur Rust et retourne un ``ReplayReport``."""
    rust = run_pcap(
        pcap_path, local_srcs=local_srcs, max_packets=max_packets,
        conf_path=conf_path, binary=binary, timeout=timeout,
    )
    return to_replay_report(rust, rules=rules)


def replay_file(
    pcap_path: str | Path,
    *,
    rules: RuleSet = DEFAULT_RULES,
    local_srcs: Iterable[str] = (),
    use_ml: bool = False,
    ml_threshold: float | None = None,
    conf_path: str | Path | None = None,
    binary: str | Path | None = None,
    timeout: float = 120.0,
) -> tuple[ReplayReport, str]:
    """Rejoue une capture avec le meilleur moteur disponible.

    Le cœur Rust est choisi s'il est compilé et que ``use_ml`` est faux
    (l'inférence IA reste côté Python). Sinon, ou si le cœur Rust échoue, le
    moteur Python ``replay_packets`` prend le relais. Retourne
    ``(rapport, moteur)`` où ``moteur`` vaut ``"rust"`` ou ``"python"``.
    """
    exe = Path(binary) if binary is not None else find_core_binary()
    if not use_ml and exe is not None and exe.is_file():
        try:
            report = replay_pcap(
                pcap_path, rules=rules, local_srcs=local_srcs,
                conf_path=conf_path, binary=exe, timeout=timeout,
            )
            return report, "rust"
        except RustCoreError:
            pass     # binaire cassé, capture illisible : le Python tranchera
    from scapy.utils import PcapReader

    with PcapReader(str(pcap_path)) as reader:
        report = replay_packets(
            reader, rules=rules, local_srcs=local_srcs,
            use_ml=use_ml, ml_threshold=ml_threshold,
        )
    return report, "python"


def list_interfaces(
    *,
    binary: str | Path | None = None,
    timeout: float = 10.0,
) -> list[tuple[str, str]]:
    """Interfaces capturables : liste de ``(nom, description)``.

    Interroge ``okami-core --list-ifaces`` (feature ``live``). Lève
    :class:`RustCoreError` si le binaire manque, s'il est compilé sans la
    feature ``live`` ou si Npcap/libpcap est indisponible.
    """
    exe = _resolve_binary(binary)
    try:
        proc = subprocess.run(
            [str(exe), "--list-ifaces"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RustCoreError(f"exécution impossible : {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"code {proc.returncode}"
        raise RustCoreError(detail)
    interfaces: list[tuple[str, str]] = []
    for raw in proc.stdout.splitlines():
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        name, _, description = line.partition("\t")
        interfaces.append((name.strip(), description.strip()))
    return interfaces


class LiveSession:
    """Capture live ``okami-core --iface ... --jsonl`` lue au fil de l'eau.

    Le binaire est lancé en sous-processus ; des threads daemon lisent sa
    sortie JSONL (alertes puis résumé) et ses erreurs, et empilent les
    événements dans une file. :meth:`wait` délivre les alertes à la demande
    et rend la main à la fin de la capture, sur ``count`` ou sur
    ``stop_event`` (:meth:`request_stop` envoie Ctrl+Break côté Windows,
    SIGINT côté Unix, puis force la terminaison si le cœur ne s'arrête pas
    dans ``timeout`` secondes).
    """

    def __init__(
        self,
        iface: str,
        *,
        bpf: str | None = None,
        promisc: bool = False,
        count: int | None = None,
        local_srcs: Iterable[str] = (),
        conf_path: str | Path | None = None,
        binary: str | Path | None = None,
        timeout: float = 5.0,
    ) -> None:
        if count is not None and count < 1:
            raise RustCoreError("--count doit être >= 1")
        exe = _resolve_binary(binary)
        args = [str(exe), "--iface", str(iface), "--jsonl"]
        if bpf:
            args += ["--bpf", str(bpf)]
        if promisc:
            args.append("--promisc")
        if count is not None:
            args += ["--count", str(count)]
        if conf_path is not None:
            args += ["--conf", str(conf_path)]
        for ip in local_srcs:
            args += ["--local", str(ip)]
        self._timeout = timeout
        self._events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._stderr: deque[str] = deque(maxlen=50)
        self._stop_sent = False
        self._stop_deadline: float | None = None
        self._protocol_error: str | None = None
        creationflags = 0
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        try:
            self._proc = subprocess.Popen(
                args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=creationflags,
            )
        except OSError as exc:
            raise RustCoreError(f"exécution impossible : {exc}") from exc
        self._reader = threading.Thread(
            target=self._pump, name="okami-core-live", daemon=True,
        )
        self._err_reader = threading.Thread(
            target=self._pump_stderr, name="okami-core-live-err", daemon=True,
        )
        self._reader.start()
        self._err_reader.start()

    @property
    def pid(self) -> int:
        return self._proc.pid

    def _pump(self) -> None:
        stream = self._proc.stdout
        try:
            if stream is not None:
                for raw in stream:
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        item = _parse_item(line)
                    except RustCoreError as exc:
                        self._protocol_error = str(exc)
                        continue
                    kind = item.get("type")
                    if kind == "alert":
                        self._events.put(("alert", _alert_from_item(item)))
                    elif kind == "summary":
                        self._events.put(("summary", item))
        finally:
            returncode = self._proc.wait()
            self._events.put(("eof", returncode))

    def _pump_stderr(self) -> None:
        stream = self._proc.stderr
        if stream is None:
            return
        for raw in stream:
            line = raw.rstrip("\r\n")
            if line:
                self._stderr.append(line)

    def request_stop(self) -> None:
        """Demande l'arrêt propre (une seule fois) ; force après timeout."""
        if self._stop_sent or self._proc.poll() is not None:
            return
        self._stop_sent = True
        self._stop_deadline = time.monotonic() + self._timeout
        try:
            if os.name == "nt":
                self._proc.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                self._proc.send_signal(signal.SIGINT)
        except (OSError, ValueError):
            self._proc.terminate()

    def wait(
        self,
        *,
        on_alert: Callable[[RustAlert], None] | None = None,
        stop_event: threading.Event | None = None,
    ) -> RustReport:
        """Lit la capture jusqu'à sa fin et retourne le rapport complet.

        ``on_alert`` est appelé pour chaque alerte dès qu'elle arrive ;
        ``stop_event`` (positionné par l'appelant) déclenche l'arrêt propre.
        Lève :class:`RustCoreError` si le cœur échoue ou produit une sortie
        illisible (sauf arrêt forcé demandé par l'appelant, qui rend les
        alertes déjà reçues).
        """
        report = RustReport()
        returncode = -1
        while True:
            if stop_event is not None and stop_event.is_set() and not self._stop_sent:
                self.request_stop()
            if (
                self._stop_deadline is not None
                and time.monotonic() >= self._stop_deadline
            ):
                if self._proc.poll() is None:
                    self._proc.kill()
                self._stop_deadline = None
            try:
                event, payload = self._events.get(timeout=0.1)
            except queue.Empty:
                continue
            if event == "alert":
                alert = payload
                report.alerts.append(alert)
                if on_alert is not None:
                    on_alert(alert)
            elif event == "summary":
                report.summary = payload
                report.packets = int(payload.get("packets", 0))
            else:      # eof
                returncode = int(payload)
                break
        self._reader.join(timeout=1.0)
        self._err_reader.join(timeout=0.3)
        if self._protocol_error is not None:
            raise RustCoreError(self._protocol_error)
        if returncode != 0 and not (self._stop_sent and not report.summary):
            detail = " | ".join(self._stderr).strip() or f"code {returncode}"
            raise RustCoreError(detail)
        if not report.summary and not self._stop_sent:
            raise RustCoreError("résumé absent de la sortie du cœur Rust")
        return report


def stream_live(
    iface: str,
    *,
    bpf: str | None = None,
    promisc: bool = False,
    count: int | None = None,
    local_srcs: Iterable[str] = (),
    conf_path: str | Path | None = None,
    binary: str | Path | None = None,
    on_alert: Callable[[RustAlert], None] | None = None,
    stop_event: threading.Event | None = None,
    timeout: float = 5.0,
) -> RustReport:
    """Capture live en streaming : lance ``okami-core --iface ... --jsonl``,
    appelle ``on_alert`` au fil de l'eau et retourne le rapport final."""
    session = LiveSession(
        iface, bpf=bpf, promisc=promisc, count=count,
        local_srcs=local_srcs, conf_path=conf_path, binary=binary,
        timeout=timeout,
    )
    return session.wait(on_alert=on_alert, stop_event=stop_event)


def python_alert_kind(message: str) -> str:
    """Type machine d'une alerte Python, déduit de son message."""
    for marker, kind in _KIND_MARKERS:
        if marker in message:
            return kind
    return "unknown"


def normalize_message(message: str) -> str:
    """Message sans son horodatage (fuseau local vs UTC)."""
    return _TIMESTAMP_RE.sub("<ts>", message)


def compare_reports(
    python_report: ReplayReport,
    rust_report: RustReport,
    *,
    ts_tolerance: float = 1e-3,
) -> list[str]:
    """Différences entre rejeu Python et rejeu Rust (vide si identiques).

    Compare le nombre de paquets, puis chaque alerte dans l'ordre : type,
    source, destination, horodatage (à ``ts_tolerance`` près) et message
    (horodatages retirés, car Python affiche en heure locale et Rust en UTC).
    """
    diffs: list[str] = []
    if python_report.packets != rust_report.packets:
        diffs.append(
            f"paquets : Python {python_report.packets} "
            f"≠ Rust {rust_report.packets}"
        )
    py_alerts = python_report.alerts
    rs_alerts = rust_report.alerts
    if len(py_alerts) != len(rs_alerts):
        diffs.append(
            f"nombre d'alertes : Python {len(py_alerts)} "
            f"≠ Rust {len(rs_alerts)}"
        )
    for index, (py_alert, rs_alert) in enumerate(
        zip_longest(py_alerts, rs_alerts)
    ):
        rank = index + 1
        if py_alert is None and rs_alert is not None:
            diffs.append(
                f"#{rank} : Rust seul — {rs_alert.kind} "
                f"{rs_alert.ts:.3f} {normalize_message(rs_alert.message)}"
            )
            continue
        if rs_alert is None and py_alert is not None:
            diffs.append(
                f"#{rank} : Python seul — {python_alert_kind(py_alert.message)} "
                f"{py_alert.at:.3f} {normalize_message(py_alert.message)}"
            )
            continue
        assert py_alert is not None and rs_alert is not None
        problems: list[str] = []
        py_kind = python_alert_kind(py_alert.message)
        if py_kind != rs_alert.kind:
            problems.append(f"type Python {py_kind} ≠ Rust {rs_alert.kind}")
        if py_alert.src_ip != (rs_alert.src or ""):
            problems.append(
                f"source Python {py_alert.src_ip!r} ≠ Rust {rs_alert.src!r}"
            )
        if py_alert.dst_ip != (rs_alert.dst or ""):
            problems.append(
                f"destination Python {py_alert.dst_ip!r} ≠ Rust {rs_alert.dst!r}"
            )
        if abs(py_alert.at - rs_alert.ts) > ts_tolerance:
            problems.append(
                f"horodatage Python {py_alert.at:.6f} ≠ Rust {rs_alert.ts:.6f}"
            )
        py_message = normalize_message(py_alert.message)
        rs_message = normalize_message(rs_alert.message)
        if py_message != rs_message:
            problems.append(
                f"message Python {py_message!r} ≠ Rust {rs_message!r}"
            )
        if problems:
            diffs.append(f"#{rank} ({py_alert.at:.3f}) : " + " ; ".join(problems))
    return diffs
