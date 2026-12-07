"""
Détection de désynchronisation TCP.

Deux signaux d'anomalie de protocole (complémentaires des scans, qui
observent les *volumes*, ici on observe la *forme* des paquets) :

- **Drapeaux impossibles** : combinaisons que la RFC 793 interdit
  (SYN+FIN, SYN+RST, FIN+RST ensemble, tous les drapeaux à la fois…).
  Les outils de scan (nmap -sX, hping3) les utilisent pour sonder des
  pare-feu sans compléter de handshake.
- **ACK hors connexion** : des paquets ACK (sans SYN) vers un flux que
  l'on n'a **jamais vu s'ouvrir** — soit un scan ACK (-sA), soit un
  paquet détourné/spoofé. On exige plusieurs occurrences
  (``desync_ack_threshold``) pour éviter les faux positifs quand la
  capture démarre au milieu d'une connexion existante.

**Logique pure** : ``feed`` retourne ``[(src, dst, message), ...]``.
"""
from __future__ import annotations

from datetime import datetime

import scapy.all as scp

from .rules import DEFAULT_RULES, RuleSet

# Drapeaux TCP (bits) : FIN=0x01 SYN=0x02 RST=0x04 PSH=0x08 ACK=0x10 URG=0x20
_FIN, _SYN, _RST = 0x01, 0x02, 0x04
_ALL = 0x3F  # les 6 drapeaux allumés (jamais légitime)


def invalid_flags(flags: int) -> str | None:
    """Nom de l'anomalie si ``flags`` est interdit par la RFC 793, sinon None."""
    if flags == _ALL:
        return "tous les drapeaux"
    if flags & _SYN and flags & _FIN:
        return "SYN+FIN"
    if flags & _SYN and flags & _RST:
        return "SYN+RST"
    if flags & _FIN and flags & _RST:
        return "FIN+RST"
    return None


class DesyncDetector:
    """Drapeaux TCP impossibles et ACK sans connexion ouverte."""

    def __init__(self, rules: RuleSet = DEFAULT_RULES):
        self.rules = rules
        # Flux vus s'ouvrir (SYN) : (src, dst, sport, dport) -> True
        self._opened: dict[tuple, bool] = {}
        # ACK hors connexion par source : ip -> horodatages
        self._stray_acks: dict[str, list[float]] = {}
        self._cooldown: dict[str, float] = {}
        self._since_purge = 0

    # ------------------------------------------------------------------
    def feed(self, pkt, now: float, local_srcs=()) -> list[tuple]:
        """Traite un paquet et retourne les alertes produites."""
        messages: list[tuple] = []
        r = self.rules
        if not pkt.haslayer(scp.IP) or not pkt.haslayer(scp.TCP):
            return messages

        ip, tcp = pkt[scp.IP], pkt[scp.TCP]
        src_ip, dst_ip = ip.src, ip.dst
        if src_ip in local_srcs:
            return messages

        flags = int(tcp.flags)
        sport, dport = int(tcp.sport), int(tcp.dport)

        # --- Drapeaux impossibles (dès le premier paquet) ---------------
        if r.desync_invalid:
            anomaly = invalid_flags(flags)
            if anomaly is not None and self._accept(src_ip, now):
                messages.append(self._message(
                    f"Drapeaux TCP invalides ({anomaly})",
                    src_ip, dst_ip, now,
                ))

        # --- Suivi des connexions ouvertes (pour l'analyse ACK) ---------
        # On mémorise les deux sens du flux : le SYN ouvre, le FIN/RST ferme.
        forward = (src_ip, dst_ip, sport, dport)
        reverse = (dst_ip, src_ip, dport, sport)
        if flags & _SYN and not flags & 0x10:  # SYN pur = ouverture
            if forward not in self._opened and len(self._opened) >= 100_000:
                # Éviction FIFO : mémoire bornée même sans FIN/RST (flux
                # dont on a raté la fermeture, capture au milieu).
                self._opened.pop(next(iter(self._opened)))
            self._opened[forward] = True
        elif flags & (_FIN | _RST):
            self._opened.pop(forward, None)
            self._opened.pop(reverse, None)

        # --- ACK sans connexion ouverte (scan ACK / paquet spoofé) ------
        # Un ACK légitime répond à un flux qu'on a vu (ou qu'on a manqué
        # car la capture a commencé après) : on ne compte que les flux
        # qui n'ont JAMAIS été vus s'ouvrir — d'où le seuil > 1.
        if flags & 0x10 and not flags & (_SYN | _RST):  # ACK sans SYN/RST
            known = forward in self._opened or reverse in self._opened
            if not known:
                hits = self._stray_acks.setdefault(src_ip, [])
                hits.append(now)
                hits[:] = [t for t in hits if now - t <= r.window]
                if len(hits) >= r.desync_ack_threshold:
                    if self._accept(src_ip, now):
                        messages.append(self._message(
                            f"ACK hors connexion ({len(hits)} paquets)",
                            src_ip, dst_ip, now,
                        ))

        self._since_purge += 1
        if self._since_purge >= r.purge_every:
            self._since_purge = 0
            self.purge(now)
        return messages

    # ------------------------------------------------------------------
    @staticmethod
    def _message(kind: str, src_ip: str, dst_ip: str, now: float) -> tuple:
        stamp = datetime.fromtimestamp(now).strftime("%d/%m/%Y %H:%M:%S")
        return (
            src_ip,
            dst_ip,
            f"[ALERTE] {kind} de {src_ip} vers {dst_ip} et signalé {stamp}",
        )

    def _accept(self, src_ip: str, now: float) -> bool:
        """Cooldown par source : une alerte toutes les ``window`` secondes."""
        last = self._cooldown.get(src_ip)
        if last is not None and now - last < self.rules.window:
            return False
        self._cooldown[src_ip] = now
        return True

    def purge(self, now: float) -> None:
        """Mémoire bornée : oublie les ACK hors fenêtre et les cooldowns."""
        window = self.rules.window
        for ip in [
            ip for ip, hits in self._stray_acks.items()
            if not hits or now - hits[-1] > window
        ]:
            del self._stray_acks[ip]
        for ip in [
            ip for ip, ts in self._cooldown.items()
            if now - ts > window
        ]:
            del self._cooldown[ip]

    def reset(self) -> None:
        """Remet l'état à zéro (nouvelle session de capture)."""
        self._opened.clear()
        self._stray_acks.clear()
        self._cooldown.clear()
        self._since_purge = 0
