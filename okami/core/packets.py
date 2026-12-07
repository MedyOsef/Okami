"""
Stockage des paquets capturés : mémoire bornée et thread-safe.

Écrit par la thread de capture, lu par l'interface : chaque accès passe
par un verrou. La taille est strictement bornée (``maxlen`` du ``deque``) :
une capture longue ne fait jamais croître la mémoire sans limite.
"""
from __future__ import annotations

import threading
from collections import deque


class PacketStore:
    """Conserve les paquets sous la forme ``(uid, ligne, paquet)``."""

    def __init__(self, max_packets: int = 20_000):
        self.max_packets = max_packets
        self._packets: deque = deque(maxlen=max_packets)
        self._lock = threading.Lock()
        self.version = 0   # incrémenté à chaque ajout (déclenche le rafraîchissement)
        self.total = 0     # total de la session, au-delà de la limite

    def append(self, uid, line, pkt) -> bool:
        """Ajoute un paquet. Retourne ``True`` si la mémoire est déjà pleine
        (le paquet le plus ancien vient d'être écarté)."""
        with self._lock:
            was_full = len(self._packets) == self.max_packets
            self._packets.append((uid, line, pkt))
            self.version += 1
            self.total += 1
        return was_full

    def snapshot(self, limit: int | None = None) -> list:
        """Copie des paquets (les ``limit`` plus récents si précisé)."""
        with self._lock:
            items = list(self._packets)
        if limit is not None:
            return items[-limit:]
        return items

    def clear(self, reset_total: bool = True) -> None:
        """Vide le stockage (nouvelle session de capture)."""
        with self._lock:
            self._packets.clear()
            self.version += 1   # force l'interface à vider sa liste
            if reset_total:
                self.total = 0

    def __len__(self) -> int:
        with self._lock:
            return len(self._packets)
