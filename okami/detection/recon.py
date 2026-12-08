"""
Détection de découverte d'hôte et de scans non-TCP.

Quatre signaux, même mécanique (comptage par source dans une fenêtre
glissante, cooldown par source, mémoire purgée) :

- **Scan UDP** : une même source touche beaucoup de ports de destination
  différents (l'équivalent UDP du scan SYN).
- **Balayage ICMP** (ping sweep) : une même source écho-request vers
  beaucoup d'hôtes différents.
- **Découverte ARP** (arping) : une même source interroge beaucoup de
  cibles ARP (« qui a cette IP ? »).
- **Port 0** : probes vers le port 0, classiquement utilisés pour sonder
  la pile réseau.

**Logique pure** : ``feed`` retourne ``[(src, dst, message), ...]``.
"""
from __future__ import annotations

from datetime import datetime

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP

from .rules import DEFAULT_RULES, RuleSet


class ReconDetector:
    """Scan UDP, ping sweep ICMP, découverte ARP et probes port 0."""

    def __init__(self, rules: RuleSet = DEFAULT_RULES):
        self.rules = rules
        # ip source -> liste d'horodatages des cibles distinctes observées
        self._udp_ports: dict[str, list[tuple[float, int]]] = {}
        self._icmp_hosts: dict[str, list[tuple[float, str]]] = {}
        self._arp_hosts: dict[str, list[tuple[float, str]]] = {}
        self._port0: dict[str, list[float]] = {}
        self._cooldown: dict[str, float] = {}
        self._since_purge = 0

    # ------------------------------------------------------------------
    def feed(self, pkt, now: float, local_srcs=()) -> list[tuple]:
        """Traite un paquet et retourne les alertes produites."""
        messages: list[tuple] = []
        r = self.rules

        if pkt.haslayer(ARP) and pkt[ARP].op == 1:
            # ARP « who-has » : découverte d'hôte (arping).
            src_ip = pkt[ARP].psrc
            target = pkt[ARP].pdst
            if src_ip not in local_srcs:
                hits = self._track(self._arp_hosts, src_ip, target, now)
                if len(hits) >= r.arp_threshold:
                    self._append(messages, self._alert(
                        "Découverte ARP", src_ip, target,
                        f"{len(hits)} cibles", now, local_srcs,
                    ))

        if not pkt.haslayer(IP):
            self._tick(now)
            return messages

        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        if src_ip in local_srcs:
            self._tick(now)
            return messages

        if pkt.haslayer(UDP):
            dport = int(pkt[UDP].dport)
            hits = self._track(self._udp_ports, src_ip, dport, now)
            if len(hits) >= r.udp_threshold:
                self._append(messages, self._alert(
                    "Scan UDP", src_ip, dst_ip,
                    f"{len(hits)} ports différents", now, local_srcs,
                ))

        elif pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            if icmp.type == 8:  # echo-request uniquement (ping)
                hits = self._track(self._icmp_hosts, src_ip, dst_ip, now)
                if len(hits) >= r.icmp_threshold:
                    self._append(messages, self._alert(
                        "Balayage ICMP", src_ip, dst_ip,
                        f"{len(hits)} hôtes différents", now, local_srcs,
                    ))

        if pkt.haslayer(TCP) and (
            int(pkt[TCP].dport) == 0 or int(pkt[TCP].sport) == 0
        ):
            stamps = self._port0.setdefault(src_ip, [])
            stamps.append(now)
            stamps[:] = [t for t in stamps if now - t <= r.window]
            if len(stamps) >= r.port0_threshold:
                self._append(messages, self._alert(
                    "Probe port 0", src_ip, dst_ip,
                    f"{len(stamps)} paquets", now, local_srcs,
                ))

        self._tick(now)
        return messages

    # ------------------------------------------------------------------
    @staticmethod
    def _append(messages: list, alert: tuple) -> None:
        """Ajoute l'alerte si elle n'est pas vide (cooldown respecté)."""
        if alert:
            messages.append(alert)
    def _track(self, table: dict, src_ip: str, target, now: float) -> list:
        """Ajoute ``target`` à la fenêtre de ``src_ip`` et la retourne
        (uniquement les éléments encore dans la fenêtre)."""
        hits = table.setdefault(src_ip, [])
        hits.append((now, target))
        window = self.rules.window
        # Cibles distinctes encore fraîches, dans l'ordre d'arrivée.
        fresh = []
        seen = set()
        for ts, value in hits:
            if now - ts <= window and value not in seen:
                seen.add(value)
                fresh.append((ts, value))
        table[src_ip] = fresh
        return fresh

    def _alert(self, kind: str, src_ip: str, dst_ip: str, detail: str,
               now: float, local_srcs) -> tuple:
        """Construit l'alerte si le cooldown de la source est passé."""
        last = self._cooldown.get(src_ip)
        if last is not None and now - last < self.rules.window:
            return ()  # déjà signalée récemment : pas de spam
        self._cooldown[src_ip] = now
        stamp = datetime.fromtimestamp(now).strftime("%d/%m/%Y %H:%M:%S")
        return (
            src_ip,
            dst_ip,
            f"[ALERTE] {kind} de {src_ip} ({detail}) et signalé {stamp}",
        )

    def _tick(self, now: float) -> None:
        """Compteur de purges (mémoire bornée, une fois tous les N paquets)."""
        self._since_purge += 1
        if self._since_purge >= self.rules.purge_every:
            self._since_purge = 0
            self.purge(now)

    def purge(self, now: float) -> None:
        """Oublie les entrées hors fenêtre (mémoire bornée)."""
        window = self.rules.window
        for table in (
            self._udp_ports, self._icmp_hosts, self._arp_hosts,
        ):
            for ip in [
                ip for ip, hits in table.items()
                if not hits or now - hits[-1][0] > window
            ]:
                del table[ip]
        for ip in [
            ip for ip, stamps in self._port0.items()
            if not stamps or now - stamps[-1] > window
        ]:
            del self._port0[ip]
        for ip in [
            ip for ip, ts in self._cooldown.items()
            if now - ts > window
        ]:
            del self._cooldown[ip]

    def reset(self) -> None:
        """Remet l'état à zéro (nouvelle session de capture)."""
        self._udp_ports.clear()
        self._icmp_hosts.clear()
        self._arp_hosts.clear()
        self._port0.clear()
        self._cooldown.clear()
        self._since_purge = 0
