"""
Tests unitaires de la détection de découverte d'hôte (recon).

Scan UDP, ping sweep ICMP, découverte ARP, probe port 0 — logique pure.
"""
from scapy.all import ARP, ICMP, IP, TCP, UDP

from okami.detection.recon import ReconDetector
from okami.detection.rules import RuleSet

# Seuils bas : les tests sont rapides et indépendants de okami.conf.
RULES = RuleSet(
    window=20.0, purge_every=1_000,
    udp_threshold=5, icmp_threshold=4, arp_threshold=4, port0_threshold=3,
)


def _recon():
    return ReconDetector(RULES)


def test_udp_scan_detected_at_threshold():
    detector = _recon()
    alerts = []
    for port in range(5):  # 5 ports différents = seuil atteint
        pkt = IP(src="203.0.113.7", dst="198.51.100.9") / UDP(dport=1000 + port)
        alerts += detector.feed(pkt, now=100.0 + port * 0.1)
    assert len(alerts) == 1
    src, dst, message = alerts[0]
    assert src == "203.0.113.7" and dst == "198.51.100.9"
    assert "Scan UDP" in message and "5 ports" in message


def test_udp_repeated_port_does_not_count():
    """Le même port touché 10 fois n'est pas un scan (1 seule cible)."""
    detector = _recon()
    alerts = []
    for i in range(10):
        pkt = IP(src="203.0.113.7", dst="198.51.100.9") / UDP(dport=53)
        alerts += detector.feed(pkt, now=100.0 + i * 0.1)
    assert alerts == []


def test_icmp_ping_sweep_detected():
    detector = _recon()
    alerts = []
    for host in range(4):  # 4 hôtes différents = seuil atteint
        pkt = IP(src="203.0.113.7", dst=f"192.168.1.{host + 1}") / ICMP(type=8)
        alerts += detector.feed(pkt, now=100.0 + host * 0.1)
    assert len(alerts) == 1
    assert "Balayage ICMP" in alerts[0][2]


def test_icmp_reply_does_not_count():
    """Les réponses (type 0) ne sont pas un balayage."""
    detector = _recon()
    alerts = []
    for host in range(6):
        pkt = IP(src="203.0.113.7", dst=f"192.168.1.{host + 1}") / ICMP(type=0)
        alerts += detector.feed(pkt, now=100.0 + host * 0.1)
    assert alerts == []


def test_arp_discovery_detected():
    detector = _recon()
    alerts = []
    for host in range(4):
        pkt = ARP(psrc="203.0.113.7", pdst=f"192.168.1.{host + 1}")
        alerts += detector.feed(pkt, now=100.0 + host * 0.1)
    assert len(alerts) == 1
    assert "Découverte ARP" in alerts[0][2]


def test_port_zero_probe_detected():
    detector = _recon()
    alerts = []
    for i in range(3):
        pkt = IP(src="203.0.113.7", dst="198.51.100.9") / TCP(
            sport=40000, dport=0, flags="S"
        )
        alerts += detector.feed(pkt, now=100.0 + i * 0.1)
    assert len(alerts) == 1
    assert "Probe port 0" in alerts[0][2]


def test_local_source_never_alerts():
    detector = _recon()
    alerts = []
    for port in range(10):
        pkt = IP(src="10.0.0.5", dst="198.51.100.9") / UDP(dport=1000 + port)
        alerts += detector.feed(pkt, now=100.0 + port * 0.1,
                                local_srcs={"10.0.0.5"})
    assert alerts == []


def test_cooldown_prevents_spam():
    """Une seule alerte par source et par fenêtre, même au-delà du seuil."""
    detector = _recon()
    alerts = []
    for i in range(20):
        pkt = IP(src="203.0.113.7", dst="198.51.100.9") / UDP(dport=2000 + i)
        alerts += detector.feed(pkt, now=100.0 + i * 0.05)
    assert len(alerts) == 1


def test_window_expiry_forgets_old_targets():
    """Les cibles hors fenêtre ne comptent plus (fenêtre glissante)."""
    detector = _recon()
    alerts = []
    for port in range(4):
        pkt = IP(src="203.0.113.7", dst="198.51.100.9") / UDP(dport=1000 + port)
        alerts += detector.feed(pkt, now=100.0 + port * 0.1)
    assert alerts == []  # 4 < 5
    # La fenêtre de 20 s est passée : les 4 premiers sont oubliés.
    for port in range(4):
        pkt = IP(src="203.0.113.7", dst="198.51.100.9") / UDP(dport=2000 + port)
        alerts += detector.feed(pkt, now=200.0 + port * 0.1)
    assert alerts == []  # toujours 4 dans la fenêtre


def test_purge_and_reset():
    detector = _recon()
    for port in range(5):
        pkt = IP(src="203.0.113.7", dst="198.51.100.9") / UDP(dport=1000 + port)
        detector.feed(pkt, now=100.0 + port * 0.1)
    assert detector._udp_ports and detector._cooldown
    detector.purge(now=1_000.0)
    assert detector._udp_ports == {} and detector._cooldown == {}
    # reset aussi
    for port in range(5):
        pkt = IP(src="203.0.113.7", dst="198.51.100.9") / UDP(dport=3000 + port)
        detector.feed(pkt, now=2_000.0 + port * 0.1)
    detector.reset()
    assert detector._udp_ports == {} and detector._icmp_hosts == {}
