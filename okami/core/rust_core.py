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
même capture.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import zip_longest
from pathlib import Path
from typing import Any

from ..detection.rules import DEFAULT_RULES, RuleSet
from ..detection.score import AttackerScore
from .replay import ReplayAlert, ReplayReport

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
    exe = Path(binary) if binary is not None else find_core_binary()
    if exe is None or not exe.is_file():
        raise RustCoreError(
            "binaire okami-core introuvable "
            "(OKAMI_CORE_BIN ou `cargo build --release` dans core-rs)"
        )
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
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RustCoreError(f"sortie JSONL illisible : {line[:120]}") from exc
        if not isinstance(item, dict):
            raise RustCoreError(f"objet JSONL inattendu : {line[:120]}")
        kind = item.get("type")
        if kind == "alert":
            report.alerts.append(RustAlert(
                ts=float(item.get("ts", 0.0)),
                kind=str(item.get("kind", "")),
                src=item.get("src"),
                dst=item.get("dst"),
                message=str(item.get("message", "")),
            ))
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
