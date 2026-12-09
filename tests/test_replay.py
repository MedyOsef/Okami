"""
Tests du rejeu PCAP hors ligne (okami.core.replay) et de l'inférence IA
à horodatages historiques (okami.ml.infer(now=...)).
"""
import json

import pytest
from scapy.all import IP, TCP, Raw

from okami import ml
from okami.core.replay import replay_packets
from okami.detection.rules import RuleSet

SRC = "203.0.113.7"
DST = "198.51.100.9"


def _syn_scan(src=SRC, count=3, start=1_000.0, step=0.1):
    """``count`` SYN vers des ports distincts, horodatages du paquet inclus."""
    packets = []
    for i in range(count):
        pkt = IP(src=src, dst=DST) / TCP(sport=40000, dport=1000 + i, flags="S")
        pkt.time = start + i * step
        packets.append(pkt)
    return packets


def test_replay_detects_scan_with_packet_timestamps():
    rules = RuleSet(window=20.0, syn_threshold=3, desync_ack_grace=0.0)
    report = replay_packets(_syn_scan(), rules=rules)
    assert report.packets == 3
    assert any("Scan SYN" in a.message for a in report.alerts)
    assert report.first_at == 1_000.0
    assert abs(report.duration - 0.2) < 1e-9
    assert report.top_sources[0][0] == SRC


def test_replay_spaced_packets_fall_outside_window():
    """Même nombre de SYN mais espacés au-delà de la fenêtre : pas d'alerte."""
    rules = RuleSet(window=5.0, syn_threshold=3, desync_ack_grace=0.0)
    packets = _syn_scan(count=3, start=1_000.0, step=10.0)
    report = replay_packets(packets, rules=rules)
    assert report.alerts == []


def test_replay_excludes_local_sources():
    rules = RuleSet(window=20.0, syn_threshold=3, desync_ack_grace=0.0)
    report = replay_packets(
        _syn_scan(src="192.168.1.10"), rules=rules,
        local_srcs={"192.168.1.10"},
    )
    assert report.alerts == []


def test_replay_max_packets_limit():
    rules = RuleSet(window=20.0, syn_threshold=3, desync_ack_grace=0.0)
    report = replay_packets(_syn_scan(count=10), rules=rules, max_packets=4)
    assert report.packets == 4


def test_replay_report_is_json_serializable():
    rules = RuleSet(window=20.0, syn_threshold=3, desync_ack_grace=0.0)
    data = replay_packets(_syn_scan(), rules=rules).to_dict()
    encoded = json.dumps(data, ensure_ascii=False)
    assert "Scan SYN" in encoded
    assert data["ml_detections"] == 0


@pytest.mark.skipif(
    not ml.enabled, reason=f"IA indisponible : {ml.unavailable_reason}"
)
def test_replay_with_ml_on_historical_timestamps():
    """Rejeu IA avec des horodatages passés : infer(now=...) ne purge rien."""
    base = 1_700_000_000.0     # bien dans le passé par rapport à l'heure murale
    packets = []

    def add(pkt, offset):
        pkt.time = base + offset
        packets.append(pkt)

    add(IP(src=SRC, dst=DST) / TCP(sport=40000, dport=80, flags="S"), 0.0)
    add(IP(src=DST, dst=SRC) / TCP(sport=80, dport=40000, flags="SA"), 0.01)
    add(IP(src=SRC, dst=DST) / TCP(sport=40000, dport=80, flags="A"), 0.02)
    # Assez de paquets pour franchir la cadence d'inférence.
    for i in range(ml.config.ml_check_packets + 10):
        add(
            IP(src=SRC, dst=DST) / TCP(sport=40000, dport=80, flags="A")
            / Raw(b"x" * 20),
            0.03 + i * 0.01,
        )

    report = replay_packets(
        packets, rules=RuleSet(desync_ack_grace=0.0),
        use_ml=True, ml_threshold=0.0,
    )
    assert report.ml_detections >= 1
    ml_alert = next(a for a in report.alerts if a.kind == "ml")
    assert ml_alert.src_ip == SRC
    assert ml_alert.at >= base
    # L'état IA est nettoyé après le rejeu.
    assert ml.flows_count() == 0
