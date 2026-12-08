"""
Tests unitaires du magasin SQLite des alertes (okami.storage.alerts).

Base réelle sur disque, mais dans un fichier temporaire : aucune fenêtre,
aucun réseau.
"""
from datetime import date, datetime
from pathlib import Path

from okami.storage.alerts import AlertStore, day_bounds, previous_day

DAY = date(2026, 12, 8)


def _store(tmp_path: Path) -> AlertStore:
    return AlertStore(tmp_path / "alerts.db", retention_days=30)


def _ts(day: date, hour: int, minute: int = 0) -> float:
    return datetime(day.year, day.month, day.day, hour, minute).timestamp()


def test_record_and_count(tmp_path):
    store = _store(tmp_path)
    base = _ts(DAY, 10)
    for i in range(3):
        store.record(base + i, "scan", "203.0.113.7", "192.168.1.10",
                     f"[ALERTE] Scan SYN n°{i}")
    assert store.count() == 3
    assert store.count(base + 1) == 2  # depuis un instant précis
    assert store.count(_ts(DAY, 11)) == 0
    store.close()


def test_count_day_is_bounded_by_civil_day(tmp_path):
    store = _store(tmp_path)
    store.record(_ts(DAY, 23, 59), "scan", "10.0.0.1", "10.0.0.2", "m")
    store.record(_ts(DAY, 0, 1), "scan", "10.0.0.1", "10.0.0.2", "m")
    # Jour suivant : hors des bornes du 08/12.
    store.record(_ts(DAY, 10) + 86_400, "scan", "10.0.0.1", "10.0.0.2", "m")
    assert store.count_day(DAY) == 2
    assert store.count_day(DAY.replace(day=7)) == 0
    store.close()


def test_top_sources_and_kinds(tmp_path):
    store = _store(tmp_path)
    base = _ts(DAY, 9)
    for i in range(3):
        store.record(base + i, "scan", "203.0.113.1", "192.168.1.10", "a")
    store.record(base + 4, "ml", "203.0.113.2", "192.168.1.10", "b")
    store.record(base + 5, "scan", "203.0.113.2", "192.168.1.10", "c")

    assert store.top_sources(base)[0] == ("203.0.113.1", 3)
    assert store.top_sources(base) == [
        ("203.0.113.1", 3), ("203.0.113.2", 2)
    ]
    assert store.top_kinds(base)[0] == ("scan", 4)
    assert store.top_sources_day(DAY)[0][0] == "203.0.113.1"
    store.close()


def test_recent_returns_newest_first(tmp_path):
    store = _store(tmp_path)
    base = _ts(DAY, 14)
    store.record(base, "scan", "10.0.0.1", "10.0.0.2", "première")
    store.record(base + 60, "scan", "10.0.0.3", "10.0.0.4", "seconde")
    rows = store.recent()
    assert [r["message"] for r in rows] == ["seconde", "première"]
    assert set(rows[0]) == {"ts", "kind", "src_ip", "dst_ip", "message"}
    assert store.recent(limit=1) == rows[:1]
    store.close()


def test_purge_respects_retention(tmp_path):
    store = AlertStore(tmp_path / "alerts.db", retention_days=7)
    now = datetime(2026, 12, 8, 12).timestamp()
    store.record(now - 10 * 86_400, "scan", "10.0.0.1", "10.0.0.2", "vieille")
    store.record(now - 60, "scan", "10.0.0.1", "10.0.0.2", "récente")
    removed = store.purge(now)
    assert removed == 1
    assert store.count() == 1
    assert store.recent()[0]["message"] == "récente"
    store.close()


def test_export_csv_and_json(tmp_path):
    store = _store(tmp_path)
    base = _ts(DAY, 11)
    store.record(base, "scan", "203.0.113.7", "192.168.1.10", "Scan SYN")
    store.record(base + 1, "ml", "203.0.113.8", "192.168.1.10", "attack 91%")

    csv_path = store.export_csv(tmp_path / "out.csv")
    lines = csv_path.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "date,kind,src_ip,dst_ip,message"
    assert len(lines) == 3
    assert "Scan SYN" in lines[1]  # ordre chronologique
    assert "attack 91%" in lines[2]

    json_path = store.export_json(tmp_path / "out.json")
    import json
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert len(payload) == 2
    assert payload[0]["kind"] == "scan"
    assert payload[0]["date"].startswith("2026-12-08")
    assert payload[1]["src_ip"] == "203.0.113.8"
    store.close()


def test_store_is_reopenable(tmp_path):
    """L'historique survit à un redémarrage (base persistée sur disque)."""
    path = tmp_path / "alerts.db"
    AlertStore(path).record(1_000.0, "scan", "10.0.0.1", "10.0.0.2", "m")
    reopened = AlertStore(path)
    assert reopened.count() == 1
    reopened.close()


def test_thread_safety_concurrent_writes(tmp_path):
    """Plusieurs threads écrivent sans erreur (verrou interne)."""
    import threading

    store = _store(tmp_path)
    errors: list[Exception] = []

    def writer(n):
        try:
            for i in range(50):
                store.record(1_000.0 + i, "scan", f"10.0.0.{n}",
                             "192.168.1.10", f"alerte {n}-{i}")
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert store.count() == 200
    store.close()


def test_day_bounds_and_previous_day():
    start, end = day_bounds(DAY)
    assert end - start == 86_400
    assert datetime.fromtimestamp(start) == datetime(2026, 12, 8, 0, 0)
    assert previous_day(DAY) == date(2026, 12, 7)
