"""
Seuils des règles de détection.

Les valeurs viennent de ``okami.conf`` (section ``[Rules]``) via
``okami.config`` ; les défauts ci-dessous sont ceux du fichier d'exemple.
Centraliser ici évite les constantes éparpillées dans les détecteurs, et
permet de tester une détection avec des seuils bas (aucune dépendance à la
configuration du poste).
"""
from __future__ import annotations

from dataclasses import dataclass

from .. import config


@dataclass(frozen=True)
class RuleSet:
    """Ensemble des seuils utilisés par les détecteurs."""

    # Fenêtre glissante des scans et purges mémoire
    window: float = 20.0
    purge_every: int = 1_000

    # Scans TCP
    syn_threshold: int = 20
    fin_threshold: int = 5
    null_threshold: int = 5
    xmas_threshold: int = 5

    # Découverte d'hôte
    udp_threshold: int = 10
    icmp_threshold: int = 10
    arp_threshold: int = 10
    port0_threshold: int = 5

    # Rafales (fenêtre courte, paquets/s par IP)
    flood_window: float = 1.0
    syn_flood_rate: int = 100
    udp_flood_rate: int = 1_000
    icmp_flood_rate: int = 100

    # Désynchronisation TCP
    desync_invalid: bool = True
    desync_ack_threshold: int = 10
    # Délai de grâce après le 1er paquet (s) : la capture démarre souvent
    # au milieu d'une connexion établie — aucun ACK hors connexion avant.
    desync_ack_grace: float = 30.0

    # Score d'attaquant
    score_window: float = 600.0
    score_top: int = 10

    @classmethod
    def from_config(cls) -> RuleSet:
        """Construit le jeu de règles à partir de ``okami.conf``."""
        return cls(
            window=config.rule_window,
            purge_every=config.rule_purge_every,
            syn_threshold=config.rule_syn_threshold,
            fin_threshold=config.rule_fin_threshold,
            null_threshold=config.rule_null_threshold,
            xmas_threshold=config.rule_xmas_threshold,
            udp_threshold=config.rule_udp_threshold,
            icmp_threshold=config.rule_icmp_threshold,
            arp_threshold=config.rule_arp_threshold,
            port0_threshold=config.rule_port0_threshold,
            flood_window=config.rule_flood_window,
            syn_flood_rate=config.rule_syn_flood_rate,
            udp_flood_rate=config.rule_udp_flood_rate,
            icmp_flood_rate=config.rule_icmp_flood_rate,
            desync_invalid=config.rule_desync_invalid,
            desync_ack_threshold=config.rule_desync_ack_threshold,
            desync_ack_grace=config.rule_desync_ack_grace,
            score_window=config.rule_score_window,
            score_top=config.rule_score_top,
        )


# Jeu par défaut : les constantes historiques (SYN_THRESHOLD, …) disparaissent
# au profit de rules.syn_threshold, etc.
DEFAULT_RULES = RuleSet()
