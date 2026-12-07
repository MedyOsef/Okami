"""
Détection de scans réseau : SYN, FIN, NULL et XMAS (fenêtre glissante).

**Logique pure** : aucune dépendance à l'interface ni à Discord. ``feed``
retourne les messages d'alerte produits par le paquet ; c'est au module
appelant de les afficher et de les envoyer. Testable sans fenêtre (pytest).

Les seuils viennent d'un ``RuleSet`` (okami.conf, section ``[Rules]``) :
voir ``okami.detection.rules``.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime

import scapy.all as scp

from .rules import DEFAULT_RULES, RuleSet


class ScanDetector:
    """Compte les tentatives par IP et signale les scans au-delà des seuils."""

    def __init__(self, rules: RuleSet = DEFAULT_RULES):
        self.rules = rules
        self.scan_attempts: dict[str, list] = defaultdict(list)
        self.alerted_ips: dict[str, float] = {}
        self._since_purge = 0

    # ------------------------------------------------------------------
    def feed(self, pkt, now: float, local_srcs=()) -> list[tuple]:
        """Traite un paquet et retourne ``[(src, dst, message), ...]``.

        ``local_srcs`` : adresses IP locales — nos propres paquets ne
        déclenchent jamais d'alerte (ni de cooldown).
        """
        messages: list[tuple] = []
        if not pkt.haslayer(scp.IP):
            return messages

        src_ip = pkt[scp.IP].src
        dst_ip = pkt[scp.IP].dst
        r = self.rules

        if pkt.haslayer(scp.TCP):
            flags = pkt[scp.TCP].flags
            if flags == "S":
                kind, threshold = "SYN", r.syn_threshold
            elif flags == "F":
                kind, threshold = "FIN", r.fin_threshold
            elif flags == 0:
                kind, threshold = "NULL", r.null_threshold
            elif flags == 0x29:
                kind, threshold = "XMAS", r.xmas_threshold
            else:
                kind = None

            if kind is not None:
                attempts = self.scan_attempts[src_ip]
                attempts.append((kind, now))
                recent = [
                    t for k, t in attempts
                    if k == kind and now - t <= r.window
                ]
                if len(recent) >= threshold:
                    message = self._message(kind, src_ip, len(recent), now)
                    if self._accept(src_ip, now, local_srcs):
                        messages.append((src_ip, dst_ip, message))
                # Nettoyage des tentatives hors fenêtre pour cette IP.
                self.scan_attempts[src_ip] = [
                    a for a in attempts if now - a[1] <= r.window
                ]

        self._since_purge += 1
        if self._since_purge >= r.purge_every:
            self._since_purge = 0
            self.purge(now)
        return messages

    # ------------------------------------------------------------------
    @staticmethod
    def _message(kind: str, src_ip: str, count: int, now: float) -> str:
        if kind == "SYN":
            stamp = datetime.fromtimestamp(now).strftime("%d/%m/%Y %H:%M:%S")
            return f"[ALERTE] Scan SYN détecté de {src_ip} et signalé {stamp}"
        return (
            f"[ALERTE] Scan {kind} détecté de {src_ip} "
            f"avec {count} tentatives {kind}."
        )

    def _accept(self, src_ip: str, now: float, local_srcs) -> bool:
        """Cooldown par IP : une alerte toutes les ``rules.window`` secondes."""
        if src_ip in local_srcs:
            return False
        last = self.alerted_ips.get(src_ip)
        if last is not None and now - last < self.rules.window:
            return False
        self.alerted_ips[src_ip] = now
        return True

    def purge(self, now: float) -> None:
        """Oublie les IPs et tentatives trop vieilles (mémoire bornée)."""
        window = self.rules.window
        for ip in [
            ip for ip, ts in self.alerted_ips.items()
            if now - ts > window
        ]:
            del self.alerted_ips[ip]
        for ip in [
            ip for ip, attempts in self.scan_attempts.items()
            if not attempts or now - attempts[-1][1] > window
        ]:
            del self.scan_attempts[ip]

    def reset(self) -> None:
        """Remet l'état à zéro (nouvelle session de capture)."""
        self.scan_attempts.clear()
        self.alerted_ips.clear()
        self._since_purge = 0
