"""
Tests unitaires des rapports (okami.storage.report) : 100 % purs.
"""
from datetime import date

from okami.storage.report import build_daily_report, build_dashboard

DAY = date(2026, 12, 8)

PROTOS = {"TCP": 80, "UDP": 15, "ICMP": 5, "Other": 0}


def test_daily_report_contains_the_headline_figures():
    text = build_daily_report(
        day=DAY,
        alert_count=7,
        top_sources=[("203.0.113.7", 5), ("198.51.100.9", 2)],
        top_kinds=[("scan", 6), ("ml", 1)],
        proto_counts=PROTOS,
        captured=1_234,
    )
    assert "08/12/2026" in text
    assert "7 alertes" in text
    assert "1 234" not in text  # pas de groupement de milliers ici
    assert "1234" in text
    assert "203.0.113.7 — 5 alerte" in text
    assert "198.51.100.9 — 2 alertes" in text
    assert "règle — 6 alertes" in text
    assert "IA — 1 alerte" in text
    assert "TCP" in text and "80" in text
    assert "Aucune alerte" not in text


def test_daily_report_singular_accents():
    text = build_daily_report(
        day=DAY, alert_count=1,
        top_sources=[("203.0.113.7", 1)],
        top_kinds=[("scan", 1)],
        proto_counts={}, captured=0,
    )
    assert "1 alerte" in text
    assert "1 alerte" in text
    assert "Paquets capturés" not in text  # captured=0 : pas de mention
    assert "aucune donnée" in text  # pas de protocole


def test_daily_report_quiet_day():
    text = build_daily_report(
        day=DAY, alert_count=0, top_sources=[], top_kinds=[],
        proto_counts=PROTOS, captured=500,
    )
    assert "0 alerte" in text
    assert "✅ Aucune alerte" in text
    assert "(aucune donnée)" in text  # aucun top source


def test_daily_report_top_kinds_labels():
    text = build_daily_report(
        day=DAY, alert_count=2, top_sources=[],
        top_kinds=[("ml", 2)], proto_counts={},
    )
    assert "IA — 2 alertes" in text


def test_dashboard_sections_and_rate():
    text = build_dashboard(
        packets_total=1_000, kept=1_000, max_packets=20_000,
        uptime_seconds=3_661, rate_per_s=42.5,
        proto_counts=PROTOS, top_sources=[("203.0.113.7", 3)],
        alert_count=3, ml_alert_count=1, ml_flows=12,
    )
    assert "1 h 01 m 01 s" in text          # uptime
    assert "42.5 paquets/s" in text         # débit
    assert "1000 capturés / 1000 conservés" in text
    assert "limite 20000" in text
    assert "3 (dont 1 détection(s) IA)" in text
    assert "12" in text                     # flux IA
    assert "TCP" in text and "80.0 %" in text  # part du protocole dominant
    assert "203.0.113.7 — 3 alertes" in text


def test_dashboard_empty():
    text = build_dashboard(
        packets_total=0, kept=0, max_packets=20_000,
        uptime_seconds=5, rate_per_s=0.0,
        proto_counts={"TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0},
        top_sources=[], alert_count=0,
    )
    assert "(aucun paquet)" in text
    assert "(aucune donnée)" in text
    assert "0.0 paquets/s" in text
