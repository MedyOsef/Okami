"""
Thread de capture (Scapy), multi-interfaces, avec watchdog.

Une thread **par interface** partageant les mêmes callbacks : la capture
peut porter sur plusieurs interfaces à la fois (dans ``start``, une
virgule sépare les noms). Les threads sont créées au premier ``start``
puis restent en veille : impossible d'avoir deux sniffers superposés, et
l'arrêt est pris en compte en moins d'une seconde grâce au ``timeout``
de ``sniff``.

**Watchdog** : :meth:`Sniffer.check` redémarre une thread morte alors
que la capture est demandée (arrêt involontaire). Une interface qui a
épuisé ses erreurs consécutives est mise de côté (``failed``) pour ne pas
être relancée en boucle.

``sniff_fn`` permet de substituer une fonction de capture factice en
tests : aucune capture réseau réelle dans ``pytest``.

Ce module ne connaît ni l'interface Tk ni Discord : il appelle
simplement les callbacks ``on_packet``, ``on_error`` et ``on_stopped``.
"""
from __future__ import annotations

import threading
import time

import scapy.all as scp  # import complet : enregistre toutes les couches

# Scapy (pkt.summary() affiche alors DNS/HTTP/… au lieu d'un simple UDP) ;
# les modules du projet importent ensuite leurs couches explicitement
# (scapy.layers.inet / l2 — compatible mypy depuis py.typed de scapy).


class Sniffer:
    """Gère les threads de capture et leur cycle de vie."""

    def __init__(self, on_packet, on_error=None, on_stopped=None,
                 timeout: float = 1.0, max_errors: int = 5,
                 idle_delay: float = 0.2, sniff_fn=None):
        """
        ``on_packet(pkt)``      : appelé pour chaque paquet capturé.
        ``on_error(reason, iface)`` : appelé à chaque erreur de sniff.
        ``on_stopped()``        : appelé quand la capture s'arrête
                                  (arrêt demandé ou épuisement des erreurs).
        ``sniff_fn``            : fonction de capture (tests).
        """
        self._on_packet = on_packet
        self._on_error = on_error or (lambda reason, iface: None)
        self._on_stopped = on_stopped or (lambda: None)
        self.timeout = timeout
        self.max_errors = max_errors
        self.idle_delay = idle_delay
        self._sniff = sniff_fn or scp.sniff

        self.wanted = False            # capture demandée par l'utilisateur
        self.ifaces: list[str] = []    # interfaces suivies
        self.bpf_filter = ""
        self.restarts = 0              # redémarrages du watchdog
        self._threads: dict[str, threading.Thread] = {}
        self._failed: set[str] = set()  # interfaces abandonnées (erreurs)
        self._lock = threading.Lock()

    # -------------------------------------------------------------- état
    @property
    def iface(self) -> str | None:
        """Première interface (compatibilité avec l'usage mono-interface)."""
        return self.ifaces[0] if self.ifaces else None

    @property
    def alive(self) -> bool:
        """Une thread de capture existe-t-elle et tourne-t-elle ?"""
        with self._lock:
            return any(t.is_alive() for t in self._threads.values())

    @property
    def failed(self) -> list[str]:
        """Interfaces abandonnées après ``max_errors`` erreurs consécutives."""
        return sorted(self._failed)

    def start(self, iface: str | list[str], bpf_filter: str = "") -> None:
        """Demande la capture sur une ou plusieurs interfaces.

        ``iface`` accepte ``"Ethernet"`` ou ``"Ethernet,Wi-Fi"`` (les
        threads manquantes sont créées, les vivantes sont conservées).
        """
        if isinstance(iface, str):
            names = [n.strip() for n in iface.split(",") if n.strip()]
        else:
            names = [str(n).strip() for n in iface if str(n).strip()]
        if not names:
            return
        self.ifaces = names
        self.bpf_filter = bpf_filter
        self.wanted = True
        with self._lock:
            self._failed.clear()
            for name in names:
                thread = self._threads.get(name)
                if thread is None or not thread.is_alive():
                    self._spawn(name)

    def stop(self) -> None:
        """Demande l'arrêt : pris en compte en ``timeout`` secondes."""
        self.wanted = False

    def check(self) -> list[str]:
        """Watchdog : redémarre les threads mortes (capture demandée).

        Retourne la liste des interfaces redémarrées (vide = tout va
        bien). Les interfaces en échec ne sont pas relancées.
        """
        restarted: list[str] = []
        if not self.wanted:
            return restarted
        with self._lock:
            for name in self.ifaces:
                if name in self._failed:
                    continue
                thread = self._threads.get(name)
                if thread is None or not thread.is_alive():
                    self._spawn(name)
                    self.restarts += 1
                    restarted.append(name)
        return restarted

    # -------------------------------------------------------------- boucle
    def _spawn(self, iface: str) -> None:
        """Crée la thread d'une interface (appelé sous verrou)."""
        thread = threading.Thread(
            target=self._loop, args=(iface,),
            name=f"okami-sniffer-{iface}", daemon=True,
        )
        self._threads[iface] = thread
        thread.start()

    def _loop(self, iface: str) -> None:
        errors = 0
        while True:
            if not self.wanted:
                time.sleep(self.idle_delay)
                continue
            try:
                self._sniff(
                    prn=self._on_packet,
                    iface=iface,
                    filter=self.bpf_filter,
                    store=0,
                    timeout=self.timeout,
                )
                errors = 0
            except Exception as exc:
                errors += 1
                self._on_error(str(exc), iface)
                if errors >= self.max_errors:
                    # Interface abandonnée : ne pas la faire replonger,
                    # et n'arrêter l'ensemble que si plus rien ne tourne.
                    with self._lock:
                        self._failed.add(iface)
                        exhausted = all(
                            name in self._failed for name in self.ifaces
                        )
                    if exhausted:
                        self.wanted = False
                        self._on_stopped()
                    return
                time.sleep(self.idle_delay)
