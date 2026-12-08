"""
Tests unitaires de la désynchronisation TCP (drapeaux invalides, ACK spoilés).
"""
from scapy.all import IP, TCP

from okami.detection.desync import DesyncDetector, invalid_flags
from okami.detection.rules import RuleSet

RULES = RuleSet(
    window=20.0, purge_every=1_000,
    desync_invalid=True, desync_ack_threshold=3,
    desync_ack_grace=0.0,   # grâce testée à part (test_grace_*).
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
    rules = RuleSet(desync_invalid=False, desync_ack_threshold=3,
                    desync_ack_grace=0.0)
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
    assert detector._started_at is None


def test_local_syn_is_tracked_and_return_ack_is_legit():
    """Bug corrigé : le SYN sortant local est suivi malgré local_srcs,
    l'ACK du serveur distant n'est donc jamais « hors connexion »."""
    detector = _desync()
    local = "10.0.0.5"
    alerts = []
    # SYN sortant de notre machine (filtré pour les alertes, mais tracké).
    alerts += detector.feed(
        IP(src=local, dst=DST) / TCP(sport=40000, dport=443, flags="S"),
        now=100.0, local_srcs={local},
    )
    # ACK de retour du serveur : le flux est connu -> aucune alerte.
    for i in range(5):
        alerts += detector.feed(
            IP(src=DST, dst=local) / TCP(sport=443, dport=40000, flags="A"),
            now=100.1 + i * 0.1, local_srcs={local},
        )
    assert alerts == []
    assert detector._opened  # le flux local est bien enregistré


def test_grace_adopts_unknown_flows():
    """Pendant desync_ack_grace, un flux jamais vu est adopté, pas compté."""
    detector = DesyncDetector(RuleSet(
        desync_ack_threshold=3, desync_ack_grace=30.0,
    ))
    alerts = []
    # ACK d'un flux établi avant le démarrage de la capture, dans la grâce.
    for i in range(5):
        alerts += detector.feed(
            IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443, flags="A"),
            now=100.0 + i * 0.1,
        )
    assert alerts == []
    assert detector._stray_acks == {}   # rien n'a été compté
    # Le flux est adopté : même flux après la grâce, toujours pas d'alerte.
    for i in range(5):
        alerts += detector.feed(
            IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443, flags="A"),
            now=140.0 + i * 0.1,
        )
    assert alerts == []


def test_stray_acks_detected_after_grace():
    """Hors grâce, un scan ACK (flux inconnus permanents) reste détecté."""
    detector = DesyncDetector(RuleSet(
        desync_ack_threshold=3, desync_ack_grace=30.0,
    ))
    # Premier paquet = départ de la grâce ; on attend la fin.
    detector.feed(
        IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443, flags="A"),
        now=100.0,
    )
    alerts = []
    for i in range(3):  # flux différents, jamais vus, hors grâce
        pkt = IP(src=SRC, dst=DST) / TCP(sport=40000 + i, dport=80,
                                         flags="A")
        alerts += detector.feed(pkt, now=140.0 + i * 0.1)
    assert len(alerts) == 1
    assert "ACK hors connexion" in alerts[0][2]


def test_grace_zero_means_disabled():
    """desync_ack_grace = 0 : détection immédiate (comportement ancien)."""
    detector = DesyncDetector(RuleSet(
        desync_ack_threshold=3, desync_ack_grace=0.0,
    ))
    alerts = []
    for i in range(3):
        alerts += detector.feed(
            IP(src=SRC, dst=DST) / TCP(sport=40000, dport=443, flags="A"),
            now=100.0 + i * 0.1,
        )
    assert len(alerts) == 1
