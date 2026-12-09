"""
Rejeu hors ligne d'une capture (fichier PCAP) sur les détecteurs.

``replay_packets`` rejoue chaque paquet avec **son horodatage d'origine**
(``pkt.time``) dans les détecteurs de règles — et optionnellement dans
l'inférence IA — exactement comme la capture en direct, mais sans
interface réseau ni fenêtre : analyse a posteriori d'une capture,
tests sur trafic réel, démos.

Les horodatages d'origine sont essentiels : les fenêtres glissantes des
détecteurs (scans, floods par taux, score…) ne veulent du sens qu'avec
le temps du paquet, pas avec l'heure à laquelle on rejoue le fichier.

**Logique pure** (hors IA globale optionnelle) : l'itérable de paquets
peut venir d'un ``PcapReader`` Scapy comme d'une liste synthétique.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from .. import ml
from ..detection import (
    AttackerScore,
    DesyncDetector,
    FloodDetector,
    ReconDetector,
    RuleSet,
    ScanDetector,
)
from ..detection.rules import DEFAULT_RULES


@dataclass
class ReplayAlert:
    """Une alerte produite pendant le rejeu."""

    at: float                    # horodatage du paquet déclencheur
    src_ip: str
    dst_ip: str
    message: str
    kind: str = "rule"           # "rule" ou "ml"

    def to_dict(self) -> dict:
        return {
            "at": self.at, "src_ip": self.src_ip, "dst_ip": self.dst_ip,
            "message": self.message, "kind": self.kind,
        }


@dataclass
class ReplayReport:
    """Résultat complet d'un rejeu."""

    packets: int = 0
    alerts: list[ReplayAlert] = field(default_factory=list)
    first_at: float | None = None
    last_at: float | None = None
    top_sources: list[tuple[str, int]] = field(default_factory=list)

    @property
    def duration(self) -> float:
        """Durée couverte par la capture (s), 0 si moins de 2 paquets."""
        if self.first_at is None or self.last_at is None:
            return 0.0
        return max(0.0, self.last_at - self.first_at)

    @property
    def ml_detections(self) -> int:
        return sum(1 for a in self.alerts if a.kind == "ml")

    def to_dict(self) -> dict:
        return {
            "packets": self.packets,
            "alerts": [a.to_dict() for a in self.alerts],
            "first_at": self.first_at,
            "last_at": self.last_at,
            "duration": self.duration,
            "top_sources": [
                {"ip": ip, "score": score} for ip, score in self.top_sources
            ],
            "ml_detections": self.ml_detections,
        }


def _packet_time(pkt, fallback: float) -> float:
    """Horodatage du paquet (float), repli sur le précédent si illisible."""
    try:
        return float(pkt.time)
    except (AttributeError, TypeError, ValueError):
        return fallback


def replay_packets(
    packets: Iterable,
    rules: RuleSet = DEFAULT_RULES,
    local_srcs: Iterable[str] = (),
    use_ml: bool = False,
    ml_threshold: float | None = None,
    max_packets: int | None = None,
) -> ReplayReport:
    """Rejoue ``packets`` dans les détecteurs et retourne le rapport.

    ``local_srcs`` : IP à exclure des alertes (celles de la machine qui a
    produit la capture) — vide par défaut, les deux sens sont alors vus
    comme externes.

    ``use_ml`` : rejoue aussi le suivi de flux XGBoost et la cadence
    d'inférence de production ; l'état du module IA est réinitialisé
    avant et après (processus CLI mono-thread).
    """
    local = frozenset(local_srcs)
    detectors = (
        ScanDetector(rules),
        ReconDetector(rules),
        FloodDetector(rules),
        DesyncDetector(rules),
    )
    score = AttackerScore(rules)
    report = ReplayReport()
    last_at = 0.0
    run_ml = use_ml and ml.enabled
    if run_ml:
        ml.reset()
    try:
        for pkt in packets:
            if max_packets is not None and report.packets >= max_packets:
                break
            now = _packet_time(pkt, last_at)
            last_at = now
            report.packets += 1
            if report.first_at is None:
                report.first_at = now
            report.last_at = now

            for detector in detectors:
                for src_ip, dst_ip, message in detector.feed(
                    pkt, now, local,
                ):
                    score.credit(src_ip, now)
                    report.alerts.append(
                        ReplayAlert(now, src_ip, dst_ip, message, "rule")
                    )

            if run_ml:
                ml.observe(pkt, now)
                if ml.due():
                    for detection in ml.infer(
                        threshold=ml_threshold, now=now,
                    ):
                        src_ip = detection["src"]
                        if src_ip in local:
                            continue     # notre propre trafic (comme en GUI)
                        message = (
                            f"[IA] {detection['label']} "
                            f"({detection['proba']:.0%}) — {src_ip} → "
                            f"{detection['dst']}:{detection['dport']} "
                            f"({detection['service']}, "
                            f"{detection['pkts']} paquets)"
                        )
                        report.alerts.append(ReplayAlert(
                            now, src_ip, detection["dst"], message, "ml",
                        ))
    finally:
        if run_ml:
            ml.reset()

    if report.last_at is not None:
        report.top_sources = score.top(report.last_at, limit=10)
    return report
