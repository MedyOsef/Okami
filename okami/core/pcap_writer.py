"""
Rotation des PCAP : écriture continue sur disque en fichiers bornés.

Plutôt que de ne garder que 20 000 paquets en mémoire (et de perdre le
reste), on peut vider la capture en continu sur disque : des fichiers de
100 Mo maximum, un fichier créé dès que le précédent est plein → capture
de longue durée sans croissance mémoire.

La thread de capture ne fait qu'**empiler** (``write``, non bloquant : la
file est bornée et les paquets au-delà sont écartés) ; seule la thread
dédiée écrit sur disque et tourne les fichiers.

**Logique pure** : ``should_rotate``, le nommage des fichiers et
l'export ponctuel (``write_capture``, pcap/pcapng selon l'extension) sont
testables sans disque (pytest).
"""
from __future__ import annotations

import logging
import queue
import threading
from datetime import datetime
from pathlib import Path

from scapy.utils import PcapWriter, wrpcap, wrpcapng

DEFAULT_MAX_BYTES = 100 * 1024 * 1024   # 100 Mo par fichier
DEFAULT_QUEUE_SIZE = 2_000              # paquets en attente d'écriture
FLUSH_EVERY = 100                       # paquets entre deux flush disque


def should_rotate(size: int, max_bytes: int) -> bool:
    """True dès que le fichier courant atteint la taille limite."""
    return max_bytes > 0 and size >= max_bytes


def next_path(directory: Path, prefix: str, index: int,
              stamp: str | None = None) -> Path:
    """Chemin du ``index``-ième fichier : ``prefix_stamp_000.pcap``.

    En cas de collision (même seconde, redémarrage rapide), on cherche le
    premier index libre : deux sessions ne s'écrasent jamais.
    """
    if stamp is None:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    while True:
        path = directory / f"{prefix}_{stamp}_{index:03d}.pcap"
        if not path.exists():
            return path
        index += 1


def pcap_format_for_path(path: Path | str) -> str:
    """Format déduit de l'extension : ``pcapng`` ou ``pcap`` (défaut)."""
    return "pcapng" if Path(path).suffix.lower() == ".pcapng" else "pcap"


def write_capture(packets, path: Path | str) -> str:
    """Écrit ``packets`` dans ``path`` au format déduit de l'extension.

    ``.pcapng`` → pcapng (timestamps haute résolution, métadonnées
    d'interface : le format recommandé) ; sinon pcap classique.
    Retourne le format utilisé (``"pcapng"`` ou ``"pcap"``).
    """
    fmt = pcap_format_for_path(path)
    if fmt == "pcapng":
        wrpcapng(str(path), list(packets))
    else:
        wrpcap(str(path), list(packets))
    return fmt


class PcapRotator:
    """Écrit les paquets sur disque et tourne les fichiers."""

    def __init__(self, directory: Path | str,
                 max_bytes: int = DEFAULT_MAX_BYTES,
                 prefix: str = "Okami",
                 queue_size: int = DEFAULT_QUEUE_SIZE,
                 logger: logging.Logger | None = None):
        self.directory = Path(directory)
        self.max_bytes = max(1, int(max_bytes))
        self.prefix = prefix
        self.dropped = 0        # paquets écartés (file saturée)
        self.written = 0        # paquets réellement écrits
        self.files: list[Path] = []

        self._queue: queue.Queue[object] = queue.Queue(maxsize=queue_size)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._writer: PcapWriter | None = None
        self._path: Path | None = None
        self._size = 0
        self._since_flush = 0
        self._logger = logger

    # ----------------------------------------------------------------- cycle de vie
    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Démarre la thread d'écriture (appel multiple sans effet)."""
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._loop, name="okami-pcap", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        """Vide la file puis ferme le fichier courant."""
        thread = self._thread
        if thread is not None and thread.is_alive():
            self._stop.set()
            thread.join(timeout=timeout)
        self._thread = None
        self._close_writer()

    # ------------------------------------------------------------------ écriture
    def write(self, pkt) -> bool:
        """Empile le paquet. Jamais bloquant : ``False`` si la file est pleine."""
        try:
            self._queue.put_nowait(pkt)
            return True
        except queue.Full:
            self.dropped += 1
            return False

    def _loop(self) -> None:
        while True:
            try:
                if self._stop.is_set():
                    # Dernier tour : on écrit ce qui reste puis on sort.
                    pkt = self._queue.get_nowait()
                else:
                    pkt = self._queue.get(timeout=0.2)
            except queue.Empty:
                if self._stop.is_set():
                    break
                continue
            try:
                self._write_one(pkt)
            except Exception as exc:  # disque plein, droits insuffisants…
                self._log("Écriture PCAP impossible : %s", exc)
                self._close_writer()
            finally:
                self._queue.task_done()

    def _write_one(self, pkt) -> None:
        if self._writer is None:
            self._open_next(0)
        assert self._writer is not None and self._path is not None
        raw = bytes(pkt)
        self._writer.write(pkt)
        self.written += 1
        # 24 d'en-tête de trame PCAP en plus du paquet lui-même.
        self._size += len(raw) + 24
        self._since_flush += 1
        if self._since_flush >= FLUSH_EVERY:
            self._since_flush = 0
            self._writer.f.flush()
        if should_rotate(self._size, self.max_bytes):
            self._rotate()

    def _open_next(self, index: int) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        path = next_path(self.directory, self.prefix, index)
        self._writer = PcapWriter(str(path), append=False, sync=False)
        self._path = path
        self._size = 0
        self._since_flush = 0
        self.files.append(path)
        self._log("Capture disque : %s", path.name)

    def _rotate(self) -> None:
        """Ferme le fichier plein et en ouvre un nouveau."""
        previous = self._path
        self._close_writer()
        index = 0
        if previous is not None:
            # L'index suit le dernier fichier ouvert (suffixe _NNN).
            try:
                index = int(previous.stem.rsplit("_", 1)[1]) + 1
            except (IndexError, ValueError):
                index = len(self.files)
        self._open_next(index)
        self._log(
            "Rotation PCAP : %s complet (%d Mo), fichier suivant.",
            previous.name if previous else "?",
            round(self.max_bytes / 1_048_576),
        )

    def _close_writer(self) -> None:
        if self._writer is not None:
            try:
                self._writer.flush()
                self._writer.close()
            except Exception as exc:  # pragma: no cover
                self._log("Fermeture PCAP impossible : %s", exc)
        self._writer = None
        self._path = None

    def _log(self, message: str, *args) -> None:
        if self._logger is not None:
            self._logger.info(message, *args)
