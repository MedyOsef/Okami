"""
Thread de capture unique (Scapy).

La thread est créée au premier ``start`` puis **reste en veille** : impossible
d'avoir deux sniffers superposés, et l'arrêt est pris en compte en moins d'une
seconde grâce au ``timeout`` de ``sniff``.

Ce module ne connaît ni l'interface Tk ni Discord : il appelle simplement
les callbacks ``on_packet``, ``on_error`` et ``on_stopped``.
"""
from __future__ import annotations

import threading
import time

import scapy.all as scp


class Sniffer:
    """Gère la thread de capture et son cycle de vie."""

    def __init__(self, on_packet, on_error=None, on_stopped=None,
                 timeout: float = 1.0, max_errors: int = 5,
                 idle_delay: float = 0.2):
        """
        ``on_packet(pkt)``      : appelé pour chaque paquet capturé.
        ``on_error(reason, iface)`` : appelé à chaque erreur de sniff.
        ``on_stopped()``        : appelé après ``max_errors`` erreurs
                                  consécutives (la capture s'arrête seule).
        """
        self._on_packet = on_packet
        self._on_error = on_error or (lambda reason, iface: None)
        self._on_stopped = on_stopped or (lambda: None)
        self.timeout = timeout
        self.max_errors = max_errors
        self.idle_delay = idle_delay

        self.wanted = False     # capture demandée par l'utilisateur
        self.iface: str | None = None
        self.bpf_filter = ""
        self._thread: threading.Thread | None = None

    @property
    def alive(self) -> bool:
        """La thread de capture existe-t-elle et tourne-t-elle ?"""
        return self._thread is not None and self._thread.is_alive()

    def start(self, iface: str, bpf_filter: str = "") -> None:
        """Demande la capture sur ``iface`` (crée la thread si nécessaire)."""
        self.iface = iface
        self.bpf_filter = bpf_filter
        self.wanted = True
        if not self.alive:
            self._thread = threading.Thread(
                target=self._loop, name="okami-sniffer", daemon=True
            )
            self._thread.start()

    def stop(self) -> None:
        """Demande l'arrêt : pris en compte en ``timeout`` secondes."""
        self.wanted = False

    def _loop(self) -> None:
        errors = 0
        while True:
            if not self.wanted:
                time.sleep(self.idle_delay)
                continue
            try:
                scp.sniff(
                    prn=self._on_packet,
                    iface=self.iface,
                    filter=self.bpf_filter,
                    store=0,
                    timeout=self.timeout,
                )
                errors = 0
            except Exception as exc:
                errors += 1
                self._on_error(str(exc), self.iface)
                if errors >= self.max_errors:
                    self.wanted = False
                    self._on_stopped()
                    errors = 0
                else:
                    time.sleep(1)
