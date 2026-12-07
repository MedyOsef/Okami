"""
Détection de rafales (floods) par taux de paquets.

Contrairement aux scans (comptage cumulé dans une fenêtre de 20 s), une
rafale se définit par un **taux** : beaucoup de paquets en peu de temps.
On compte donc sur une fenêtre courte (``rules.flood_sign_window`` = 1 s)
et on compare au nombre maximal de paquets autorisés par seconde.

Trois signaux :

- **SYN flood** : vagues de connexions qui ne s'établissent jamais.
- **UDP flood** : décharge de datagrammes vers une cible.
- **ICMP flood** : tempête de ping.

**Logique pure** : ``feed`` retourne ``[(src, dst, message), ...]``.
"""
from __future__ import annotations

from collections import deque
from datetime import datetime

import scapy.all as scp

from .rules import DEFAULT_RULES, RuleSet


class FloodDetector:
    """Compte les paquets par IP sur une fenêtre courte et compare au taux."""

    def __init__(self, rules: RuleSet = DEFAULT_RULES):
        self.rules = rules
        # (kind, ip source) -> horodatages des paquets de la fenêtre courte
        self._times: dict[tuple[str, str], deque] = {}
        self._cooldown: dict[tuple[str, str], float] = {}
        self._since_purge = 0

    # ------------------------------------------------------------------
    def feed(self, pkt, now: float, local_srcs=()) -> list[tuple]:
        """Traite un paquet et retourne les alertes produites."""
        messages: list[tuple] = []
        if not pkt.haslayer(scp.IP):
            return messages

        src_ip = pkt[scp.IP].src
        dst_ip = pkt[scp.IP].dst
        if src_ip in local_srcs:
            return messages

        r = self.rules
        if pkt.haslayer(scp.TCP) and int(pkt[scp.TCP].flags) & 0x02:
            kind, rate = "SYN flood", r.syn_flood_rate
        elif pkt.haslayer(scp.UDP):
            kind, rate = "UDP flood", r.udp_flood_rate
        elif pkt.haslayer(scp.ICMP):
            kind, rate = "ICMP flood", r.icmp_flood_rate
        else:
            kind = None

        if kind is not None:
            key = (kind, src_ip)
            times = self._times.setdefault(key, deque())
            times.append(now)
            # Fenêtre glissante courte : on ne garde que les paquets
            # encore dans flood_window secondes.
            cutoff = now - r.flood_window
            while times and times[0] < cutoff:
                times.popleft()
            if len(times) >= rate:
                last = self._cooldown.get(key)
                if last is None or now - last >= r.window:
                    self._cooldown[key] = now
                    stamp = datetime.fromtimestamp(now).strftime(
                        "%d/%m/%Y %H:%M:%S"
                    )
                    messages.append((
                        src_ip,
                        dst_ip,
                        f"[ALERTE] {kind} de {src_ip} vers {dst_ip} "
                        f"({len(times)} paquets/{r.flood_window:g}s) "
                        f"et signalé {stamp}",
                    ))
                    times.clear()  # la fenêtre est consommée par l'alerte

        self._since_purge += 1
        if self._since_purge >= r.purge_every:
            self._since_purge = 0
            self.purge(now)
        return messages

    # ------------------------------------------------------------------
    def purge(self, now: float) -> None:
        """Oublie les fenêtres vides et les cooldowns expirés."""
        cutoff = now - self.rules.flood_window
        for key in [
            key for key, times in self._times.items()
            if not times or times[-1] < cutoff
        ]:
            del self._times[key]
        for key in [
            key for key, ts in self._cooldown.items()
            if now - ts > self.rules.window
        ]:
            del self._cooldown[key]

    def reset(self) -> None:
        """Remet l'état à zéro (nouvelle session de capture)."""
        self._times.clear()
        self._cooldown.clear()
        self._since_purge = 0
