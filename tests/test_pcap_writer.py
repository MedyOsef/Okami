"""
Tests unitaires de la rotation des PCAP (okami.core.pcap_writer).

Fichiers réels mais minuscules (2 Ko) dans un dossier temporaire : aucune
fenêtre, aucun réseau.
"""
import time

from scapy.all import IP, TCP
from scapy.utils import rdpcap

from okami.core.pcap_writer import (
    PcapRotator,
    next_path,
    pcap_format_for_path,
    should_rotate,
    write_capture,
)

MAX_BYTES = 2_000          # 2 Ko : la rotation est atteinte en ~30 paquets
PACKET_SIZE_SLACK = 200    # marge d'une seule trame au-delà du seuil


def _pkt(i: int):
    return (IP(src="203.0.113.7", dst="198.51.100.9")
            / TCP(sport=40000 + i % 20000, dport=80, flags="S"))


def test_should_rotate():
    assert should_rotate(0, 100) is False
    assert should_rotate(99, 100) is False
    assert should_rotate(100, 100) is True
    assert should_rotate(500, 100) is True
    assert should_rotate(10**9, 0) is False  # 0 = limite inutilisable


def test_next_path_avoids_overwriting(tmp_path):
    stamp = "20261208_100000"
    first = next_path(tmp_path, "Okami", 0, stamp=stamp)
    assert first.name == f"Okami_{stamp}_000.pcap"
    first.write_bytes(b"existant")
    second = next_path(tmp_path, "Okami", 0, stamp=stamp)
    assert second != first              # jamais d'écrasement
    assert second.name.endswith("_001.pcap")


def test_rotation_creates_several_files(tmp_path):
    rotator = PcapRotator(tmp_path, max_bytes=MAX_BYTES, prefix="T")
    rotator.start()
    total = 300
    for i in range(total):
        assert rotator.write(_pkt(i)) is True
    rotator._queue.join()               # tout est écrit (ou écarté)
    rotator.stop()

    files = sorted(tmp_path.glob("*.pcap"))
    assert rotator.written == total
    assert rotator.dropped == 0
    assert len(files) >= 2, "la rotation n'a pas eu lieu"
    for path in files:
        size = path.stat().st_size
        assert size <= MAX_BYTES + PACKET_SIZE_SLACK, path.name
        assert size > 0
    # Les fichiers sont de vrais PCAP lisibles.
    assert len(rdpcap(str(files[0]))) > 0


def test_drop_when_queue_full_is_never_blocking(tmp_path):
    """File saturée : write() écarte le paquet au lieu de bloquer la capture."""
    rotator = PcapRotator(tmp_path, queue_size=1)
    assert rotator.write(_pkt(1)) is True
    assert rotator.write(_pkt(2)) is False
    assert rotator.dropped == 1
    rotator.stop()                      # jamais démarrée : sans effet


def test_stop_without_start_is_safe(tmp_path):
    rotator = PcapRotator(tmp_path)
    rotator.stop()
    assert rotator.running is False
    assert list(tmp_path.glob("*.pcap")) == []


def test_start_is_idempotent(tmp_path):
    rotator = PcapRotator(tmp_path)
    rotator.start()
    rotator.start()                     # second appel : aucun effet
    try:
        assert rotator.running is True
        rotator.write(_pkt(1))
        rotator._queue.join()
        assert rotator.written == 1
    finally:
        rotator.stop()


def test_write_after_stop_does_not_reopen(tmp_path):
    rotator = PcapRotator(tmp_path, max_bytes=MAX_BYTES)
    rotator.start()
    rotator.write(_pkt(1))
    rotator._queue.join()
    rotator.stop()
    files_before = len(list(tmp_path.glob("*.pcap")))
    assert files_before == 1
    # La file accepte encore (l'app ne le fait pas) mais rien n'est écrit.
    rotator.write(_pkt(2))
    time.sleep(0.3)
    assert len(list(tmp_path.glob("*.pcap"))) == files_before
    rotator.stop()


# ------------------------------------------------------------ export pcapng
def test_pcap_format_for_path():
    assert pcap_format_for_path("capture.pcapng") == "pcapng"
    assert pcap_format_for_path("CAPTURE.PCAPNG") == "pcapng"
    assert pcap_format_for_path("capture.pcap") == "pcap"
    assert pcap_format_for_path("capture") == "pcap"
    assert pcap_format_for_path("capture.txt") == "pcap"


def _timed_packets():
    packets = []
    for i in range(3):
        pkt = _pkt(i)
        pkt.time = 1_700_000_000.25 + i * 0.5
        packets.append(pkt)
    return packets


def test_write_capture_pcapng_round_trip(tmp_path):
    """pcapng : relu par rdpcap/PcapReader, horodatages conservés."""
    path = tmp_path / "capture.pcapng"
    assert write_capture(_timed_packets(), path) == "pcapng"
    assert path.exists() and path.stat().st_size > 0
    # Le fichier commence par le magic pcapng (0x0A0D0D0A en little-endian).
    assert path.read_bytes()[:4] == b"\n\r\r\n"
    got = rdpcap(str(path))
    assert len(got) == 3
    assert abs(float(got[0].time) - 1_700_000_000.25) < 0.01


def test_write_capture_pcap_round_trip(tmp_path):
    path = tmp_path / "capture.pcap"
    assert write_capture(_timed_packets(), path) == "pcap"
    assert path.read_bytes()[:4] != b"\n\r\r\n"     # pas le magic pcapng
    got = rdpcap(str(path))
    assert len(got) == 3
    assert abs(float(got[2].time) - 1_700_000_001.25) < 0.01
