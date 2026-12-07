"""
Tests unitaires de la désynchronisation TCP (drapeaux invalides, ACK spoilés).
"""
from scapy.all import IP, TCP

from okami.detection.desync import DesyncDetector, invalid_flags
from okami.detection.rules import RuleSet

RULES = RuleSet(
    window=20.0, purge_every=1_000,
    desync_invalid=True, desync_ack_threshold=3,
)

SRC = "203.0.113.7"
DST = "192.168.1.10"


def _desync():
    return DesyncDetector(RULES)


def test_invalid_flags_helper():
    """La RFC 793 interdit ces combinaisons, et rien d'autre de courant."""
    assert invalid_flags(0x23) == "SYN+FIN"       # SYN+FIN
    assert invalid_flags(0x06) == "SYN+RST"
    assert invalid_flags(0x05) == "FIN+RST"
    assert invalid_flags(0x3F) == "tous les drapeaux"
    assert invalid_flags(0x02) is None            # SYN pur
    assert invalid_flags(0x10) is None            # ACK pur
    assert invalid_flags(0x18) is None            # PSH+ACK (flux normal)


def test_invalid_flags_alert_immediately():
    detector = _desync()
    pkt = IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443, flags=0x23)
    alerts = detector.feed(pkt, now=100.0)
    assert len(alerts) == 1
    src, dst, message = alerts[0]
    assert src == SRC and dst == DST
    assert "Drapeaux TCP invalides" in message and "SYN+FIN" in message


def test_valid_handshake_never_alerts():
    """SYN → SYN/ACK → ACK : flux normal, aucune alerte."""
    detector = _desync()
    alerts = []
    alerts += detector.feed(
        IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443, flags="S"),
        now=100.0,
    )
    alerts += detector.feed(
        IP(src=DST, dst=SRC) / TCP(sport=443, dport=40000, flags="SA"),
        now=100.1,
    )
    alerts += detector.feed(
        IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443, flags="A"),
        now=100.2,
    )
    assert alerts == []


def test_stray_acks_detected_at_threshold():
    """Des ACK vers un flux jamais vu s'ouvrir, au-delà du seuil."""
    detector = _desync()
    alerts = []
    for i in range(3):  # seuil = 3
        pkt = IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443, flags="A")
        alerts += detector.feed(pkt, now=100.0 + i * 0.1)
    assert len(alerts) == 1
    assert "ACK hors connexion" in alerts[0][2]


def test_ack_after_seen_syn_is_legit():
    """Un SYN vu puis des ACK : connexion ouverte, pas d'alerte."""
    detector = _desync()
    alerts = []
    alerts += detector.feed(
        IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443, flags="S"),
        now=100.0,
    )
    for i in range(5):
        pkt = IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443, flags="A")
        alerts += detector.feed(pkt, now=100.1 + i * 0.1)
    assert alerts == []


def test_local_source_never_alerts():
    detector = _desync()
    alerts = []
    for i in range(5):
        pkt = IP(src="10.0.0.5", dst=DST) / TCP(sport=40000, dport=443,
                                                flags=0x23)
        alerts += detector.feed(pkt, now=100.0 + i * 0.1,
                                local_srcs={"10.0.0.5"})
    assert alerts == []


def test_cooldown_prevents_spam():
    """Une seule alerte de drapeaux par source et par fenêtre."""
    detector = _desync()
    alerts = []
    for i in range(10):
        pkt = IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443, flags=0x23)
        alerts += detector.feed(pkt, now=100.0 + i * 0.1)
    assert len(alerts) == 1


def test_desync_disabled_by_rule():
    """desync_invalid = false : les drapeaux invalides sont ignorés."""
    rules = RuleSet(desync_invalid=False, desync_ack_threshold=3)
    detector = DesyncDetector(rules)
    pkt = IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443, flags=0x23)
    assert detector.feed(pkt, now=100.0) == []


def test_fin_rst_closes_tracked_flow():
    """FIN puis ACK : la fermeture ouvre la porte à une alerte ACK."""
    detector = _desync()
    # Ouverture puis fermeture propre du flux.
    detector.feed(IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443,
                                             flags="S"), now=100.0)
    detector.feed(IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443,
                                             flags="F"), now=100.1)
    alerts = []
    for i in range(3):
        pkt = IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443, flags="A")
        alerts += detector.feed(pkt, now=100.2 + i * 0.1)
    assert len(alerts) == 1


def test_purge_and_reset():
    detector = _desync()
    for i in range(3):
        pkt = IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443, flags="A")
        detector.feed(pkt, now=100.0 + i * 0.1)
    assert detector._stray_acks and detector._cooldown
    detector.purge(now=1_000.0)
    assert detector._stray_acks == {} and detector._cooldown == {}
    detector.reset()
    assert detector._stray_acks == {} and detector._opened == {}
