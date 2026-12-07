"""
Tests unitaires de la détection de rafales (floods).

Comptage par taux sur fenêtre courte : logique pure, horodatages simulés.
"""
from scapy.all import ICMP, IP, TCP, UDP

from okami.detection.floods import FloodDetector
from okami.detection.rules import RuleSet

# Seuils bas : les tests sont rapides et indépendants de okami.conf.
RULES = RuleSet(
    window=20.0, purge_every=1_000,
    flood_window=1.0, syn_flood_rate=10, udp_flood_rate=10,
    icmp_flood_rate=10,
)


def _floods():
    return FloodDetector(RULES)


def test_syn_flood_detected_at_rate():
    detector = _floods()
    alerts = []
    for i in range(10):
        pkt = IP(src="203.0.113.7", dst="198.51.100.9") / TCP(
            sport=40000, dport=443, flags="S"
        )
        alerts += detector.feed(pkt, now=100.0 + i * 0.05)
    assert len(alerts) == 1
    src, dst, message = alerts[0]
    assert src == "203.0.113.7" and dst == "198.51.100.9"
    assert "SYN flood" in message


def test_slow_traffic_is_not_a_flood():
    """Même nombre de paquets, mais étalés : pas de rafale."""
    detector = _floods()
    alerts = []
    for i in range(10):
        pkt = IP(src="203.0.113.7", dst="198.51.100.9") / TCP(
            sport=40000, dport=443, flags="S"
        )
        # 1 paquet toutes les 5 s : jamais plus de 1 dans flood_window (1 s).
        alerts += detector.feed(pkt, now=100.0 + i * 5.0)
    assert alerts == []


def test_udp_and_icmp_floods_detected():
    cases = [
        (UDP(dport=1234), "UDP flood"),
        (ICMP(type=8), "ICMP flood"),
    ]
    for layer, expected in cases:
        detector = _floods()
        alerts = []
        for i in range(10):
            pkt = IP(src="203.0.113.7", dst="198.51.100.9") / layer
            alerts += detector.feed(pkt, now=100.0 + i * 0.05)
        assert len(alerts) == 1, f"alerte {expected} manquante"
        assert expected in alerts[0][2]


def test_cooldown_prevents_spam():
    """Une seule alerte par fenêtre même si la rafale continue."""
    detector = _floods()
    alerts = []
    for i in range(40):  # 4 seuils consécutifs dans la même seconde
        pkt = IP(src="203.0.113.7", dst="198.51.100.9") / TCP(
            sport=40000, dport=443, flags="S"
        )
        alerts += detector.feed(pkt, now=100.0 + i * 0.02)
    assert len(alerts) == 1


def test_local_source_never_alerts():
    detector = _floods()
    alerts = []
    for i in range(20):
        pkt = IP(src="10.0.0.5", dst="198.51.100.9") / UDP(dport=9999)
        alerts += detector.feed(pkt, now=100.0 + i * 0.02,
                                local_srcs={"10.0.0.5"})
    assert alerts == []


def test_distinct_sources_are_independent():
    detector = _floods()
    alerts = []
    for ip in ("203.0.113.1", "203.0.113.2"):
        for i in range(10):
            pkt = IP(src=ip, dst="198.51.100.9") / UDP(dport=9999)
            alerts += detector.feed(pkt, now=100.0 + i * 0.05)
    assert len(alerts) == 2
    assert {a[0] for a in alerts} == {"203.0.113.1", "203.0.113.2"}


def test_window_slides_forward():
    """Les paquets sortis de la fenêtre courte ne comptent plus."""
    detector = _floods()
    alerts = []
    # 9 paquets dans la fenêtre, puis une pause > flood_window : la
    # fenêtre se vide et le 10e repart de zéro.
    for i in range(9):
        pkt = IP(src="203.0.113.7", dst="198.51.100.9") / UDP(dport=9999)
        alerts += detector.feed(pkt, now=100.0 + i * 0.05)
    pkt = IP(src="203.0.113.7", dst="198.51.100.9") / UDP(dport=9999)
    alerts += detector.feed(pkt, now=102.0)  # fenêtre vidée
    assert alerts == []
    for i in range(9):
        pkt = IP(src="203.0.113.7", dst="198.51.100.9") / UDP(dport=9999)
        alerts += detector.feed(pkt, now=102.0 + 0.1 + i * 0.05)
    assert len(alerts) == 1


def test_purge_and_reset():
    detector = _floods()
    for i in range(10):
        pkt = IP(src="203.0.113.7", dst="198.51.100.9") / UDP(dport=9999)
        detector.feed(pkt, now=100.0 + i * 0.05)
    assert detector._times and detector._cooldown
    detector.purge(now=1_000.0)
    assert detector._times == {} and detector._cooldown == {}
    detector.reset()
    assert detector._times == {} and detector._cooldown == {}


def test_non_ip_packet_is_ignored():
    from scapy.all import Ether

    detector = _floods()
    ether = Ether() / UDP(dport=53)
    assert detector.feed(ether, now=100.0) == []
