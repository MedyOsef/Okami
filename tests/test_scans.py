"""
Tests unitaires de la détection de scans (okami.detection.scans).

Logique pure sur paquets synthétiques : aucune fenêtre, aucune capture.
"""
from scapy.all import IP, TCP

from okami.detection.rules import DEFAULT_RULES
from okami.detection.scans import ScanDetector

SRC = "203.0.113.7"       # TEST-NET-3 : jamais notre IP locale
DST = "192.168.1.10"


def _syn(flags="S", src=SRC, dst=DST, dport=443):
    return IP(src=src, dst=dst) / TCP(sport=40000, dport=dport, flags=flags)


def _feed(detector, pkt, now, local_srcs=()):
    return detector.feed(pkt, now, local_srcs=local_srcs)


def test_syn_scan_detected_at_threshold():
    detector = ScanDetector()
    alerts = []
    for i in range(DEFAULT_RULES.syn_threshold):
        alerts += _feed(detector, _syn(), now=100.0 + i * 0.1)
    assert len(alerts) == 1, "une seule alerte pour le seuil atteint"
    src, dst, message = alerts[0]
    assert src == SRC and dst == DST
    assert "Scan SYN" in message and SRC in message


def test_no_alert_below_threshold():
    detector = ScanDetector()
    alerts = []
    for i in range(DEFAULT_RULES.syn_threshold - 1):
        alerts += _feed(detector, _syn(), now=100.0 + i * 0.1)
    assert alerts == []


def test_fin_null_xmas_detected():
    """Les 3 autres signatures se déclenchent au-delà de leur seuil."""
    cases = [
        ("F", "FIN"),
        (0, "NULL"),
        (0x29, "XMAS"),
    ]
    for flag_value, kind in cases:
        detector = ScanDetector()
        alerts = []
        for i in range(DEFAULT_RULES.fin_threshold):
            alerts += _feed(
                detector, _syn(flags=flag_value, src="198.51.100.9"),
                now=200.0 + i * 0.1,
            )
        assert len(alerts) == 1, f"alerte {kind} manquante"
        assert f"Scan {kind}" in alerts[0][2]


def test_cooldown_suppresses_repeat_alerts():
    """Une alerte par IP et par fenêtre glissante (pas de spam)."""
    detector = ScanDetector()
    threshold = DEFAULT_RULES.syn_threshold
    alerts = []
    # Deux fois le seuil dans la même fenêtre : une seule alerte.
    for i in range(threshold * 2):
        alerts += _feed(detector, _syn(), now=100.0 + i * 0.05)
    assert len(alerts) == 1


def test_local_source_never_alerts():
    """Nos propres paquets (IP locale) ne déclenchent jamais d'alerte."""
    detector = ScanDetector()
    alerts = []
    for i in range(DEFAULT_RULES.syn_threshold + 5):
        alerts += _feed(
            detector, _syn(src="10.0.0.5"), now=100.0 + i * 0.1,
            local_srcs={"10.0.0.5"},
        )
    assert alerts == []


def test_alerts_from_distinct_ips_are_independent():
    detector = ScanDetector()
    alerts = []
    # Deux IP distinctes atteignent chacune le seuil.
    for ip in ("203.0.113.1", "203.0.113.2"):
        for i in range(DEFAULT_RULES.syn_threshold):
            alerts += _feed(detector, _syn(src=ip), now=100.0 + i * 0.1)
    assert len(alerts) == 2
    assert {a[0] for a in alerts} == {"203.0.113.1", "203.0.113.2"}


def test_custom_ruleset_lowers_threshold():
    """Un RuleSet maison rend la détection testable avec de petits seuils."""
    from okami.detection.rules import RuleSet

    rules = RuleSet(syn_threshold=3)
    detector = ScanDetector(rules)
    alerts = []
    for i in range(3):
        alerts += _feed(detector, _syn(), now=100.0 + i * 0.1)
    assert len(alerts) == 1


def test_purge_forgets_old_entries():
    """Mémoire bornée : les IPs hors fenêtre sont oubliées."""
    detector = ScanDetector()
    for i in range(DEFAULT_RULES.syn_threshold):
        _feed(detector, _syn(), now=100.0 + i * 0.1)
    assert detector.alerted_ips, "l'IP doit être en cooldown"
    detector.purge(now=1_000.0)
    assert detector.alerted_ips == {}
    assert detector.scan_attempts == {}


def test_reset_clears_everything():
    detector = ScanDetector()
    for i in range(DEFAULT_RULES.syn_threshold):
        _feed(detector, _syn(), now=100.0 + i * 0.1)
    detector.reset()
    assert detector.alerted_ips == {}
    assert detector.scan_attempts == {}
    # Après remise à zéro, une nouvelle détection est possible immédiatement.
    alerts = []
    for i in range(DEFAULT_RULES.syn_threshold):
        alerts += _feed(detector, _syn(), now=2_000.0 + i * 0.1)
    assert len(alerts) == 1


def test_non_ip_packet_is_ignored():
    from scapy.all import UDP, Ether

    detector = ScanDetector()
    ether = Ether() / UDP(dport=53)
    assert _feed(detector, ether, now=100.0) == []
