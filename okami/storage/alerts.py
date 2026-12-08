"""
Magasin SQLite des alertes : historique horodaté, requêtes, exports.

L'écriture vient de la thread de capture (une alerte à la fois, jamais
bloquante grâce au verrou) et la lecture de la thread d'interface (exports,
tableau de bord, rapport quotidien). Une seule connexion ``sqlite3`` est
partagée, protégée par un ``threading.Lock``, en mode WAL pour que les
lectures n'attendent pas les écritures.

Mémoire disque bornée : ``purge`` oublie les alertes plus vieilles que
``retention_days`` (appelé périodiquement, jamais à chaque alerte).

**Logique pure autant que possible** : les calculs (classements, rapports)
sont testables sans fenêtre ni réseau — ``pytest``.
"""
from __future__ import annotations

import csv
import json
import sqlite3
import threading
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import cast

# Schéma : une ligne par alerte. ``kind`` discrimine "scan", "ml", "report"…
_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      REAL    NOT NULL,
    kind    TEXT    NOT NULL,
    src_ip  TEXT    NOT NULL,
    dst_ip  TEXT    NOT NULL,
    message TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts (ts);
"""

_ROW = ("ts", "kind", "src_ip", "dst_ip", "message")


class AlertStore:
    """Historique des alertes dans un fichier SQLite (thread-safe)."""

    def __init__(self, db_path: Path | str, retention_days: int = 30):
        self.db_path = Path(db_path)
        self.retention_days = max(1, retention_days)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(
            str(self.db_path), check_same_thread=False
        )
        # WAL : les lectures (exports) ne bloquent pas les écritures.
        self._conn.execute("PRAGMA journal_mode=WAL")
        with self._lock, self._conn:
            self._conn.executescript(_SCHEMA)

    # ------------------------------------------------------------------ écriture
    def record(self, ts: float, kind: str, src_ip: str, dst_ip: str,
               message: str) -> None:
        """Ajoute une alerte. Rapide (index unique) : appelée en temps réel."""
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO alerts (ts, kind, src_ip, dst_ip, message) "
                "VALUES (?, ?, ?, ?, ?)",
                (ts, kind, str(src_ip), str(dst_ip), message),
            )

    def purge(self, now: float | None = None) -> int:
        """Oublie les alertes plus vieilles que la rétention. Retourne le
        nombre de lignes supprimées."""
        if now is None:
            now = datetime.now().timestamp()
        cutoff = now - self.retention_days * 86_400
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM alerts WHERE ts < ?", (cutoff,)
            )
            return cur.rowcount if cur.rowcount > 0 else 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------- lecture
    def count(self, since: float = 0.0,
              until: float | None = None) -> int:
        """Nombre d'alertes dans ``[since, until)`` (epoch, ``None`` = ∞)."""
        sql = "SELECT COUNT(*) FROM alerts WHERE ts >= ?"
        params: list[float] = [since]
        if until is not None:
            sql += " AND ts < ?"
            params.append(until)
        with self._lock:
            row = self._conn.execute(sql, params).fetchone()
        return int(row[0]) if row else 0

    def top_sources(self, since: float = 0.0, limit: int = 10,
                    until: float | None = None) -> list[tuple[str, int]]:
        """Classement ``[(ip, n), ...]`` des sources d'alerte."""
        sql = (
            "SELECT src_ip, COUNT(*) AS n FROM alerts "
            "WHERE ts >= ?"
        )
        params: list[object] = [since]
        if until is not None:
            sql += " AND ts < ?"
            params.append(until)
        sql += " GROUP BY src_ip ORDER BY n DESC, src_ip LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [(str(ip), int(n)) for ip, n in rows]

    def top_kinds(self, since: float = 0.0, limit: int = 10,
                  until: float | None = None) -> list[tuple[str, int]]:
        """Classement ``[(type, n), ...]`` des types d'alerte."""
        sql = "SELECT kind, COUNT(*) AS n FROM alerts WHERE ts >= ?"
        params: list[object] = [since]
        if until is not None:
            sql += " AND ts < ?"
            params.append(until)
        sql += " GROUP BY kind ORDER BY n DESC, kind LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [(str(kind), int(n)) for kind, n in rows]

    def recent(self, limit: int = 100,
               since: float = 0.0) -> list[dict[str, object]]:
        """Dernières alertes, de la plus récente à la plus ancienne."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts, kind, src_ip, dst_ip, message FROM alerts "
                "WHERE ts >= ? ORDER BY ts DESC, id DESC LIMIT ?",
                (since, limit),
            ).fetchall()
        return [dict(zip(_ROW, row, strict=True)) for row in rows]

    def count_day(self, day: date) -> int:
        """Nombre d'alertes sur une journée civile (heure locale)."""
        start, end = self.day_range(day)
        return self.count(start, end)

    def top_sources_day(self, day: date,
                        limit: int = 10) -> list[tuple[str, int]]:
        start, end = self.day_range(day)
        return self.top_sources(start, limit, until=end)

    def top_kinds_day(self, day: date,
                      limit: int = 10) -> list[tuple[str, int]]:
        start, end = self.day_range(day)
        return self.top_kinds(start, limit, until=end)

    # ------------------------------------------------------------------- exports
    def export_csv(self, path: Path | str, since: float = 0.0) -> Path:
        """Écrit l'historique en CSV (UTF-8, ouvrable par Excel)."""
        rows = self.recent(limit=1_000_000, since=since)
        target = Path(path)
        with open(target, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(("date", "kind", "src_ip", "dst_ip", "message"))
            for row in reversed(rows):  # ordre chronologique
                writer.writerow((
                    datetime.fromtimestamp(cast(float, row["ts"]))
                    .strftime("%d/%m/%Y %H:%M:%S"),
                    row["kind"], row["src_ip"], row["dst_ip"], row["message"],
                ))
        return target

    def export_json(self, path: Path | str, since: float = 0.0) -> Path:
        """Écrit l'historique en JSON (liste d'objets horodatés)."""
        rows = self.recent(limit=1_000_000, since=since)
        payload = []
        for row in reversed(rows):
            item = dict(row)
            item["date"] = (
                datetime.fromtimestamp(cast(float, row["ts"]))
                .strftime("%Y-%m-%d %H:%M:%S")
            )
            payload.append(item)
        target = Path(path)
        target.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return target

    # ------------------------------------------------------------------ divers
    def day_range(self, day: date) -> tuple[float, float]:
        """Bornes ``(début, fin)`` d'une journée civile en epoch."""
        start = datetime(day.year, day.month, day.day).timestamp()
        return start, start + 86_400

    def age_days(self) -> int:
        """Âge du plus ancien enregistrement, en jours (0 si vide)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT MIN(ts) FROM alerts"
            ).fetchone()
        if not row or row[0] is None:
            return 0
        elapsed = datetime.now().timestamp() - float(row[0])
        return max(0, int(elapsed // 86_400))


def default_store() -> AlertStore | None:
    """Magasin branché sur la config, ou ``None`` si désactivé."""
    from .. import config

    if not config.storage_enabled:
        return None
    return AlertStore(
        config.storage_db_path,
        retention_days=config.storage_retention_days,
    )


def day_bounds(day: date) -> tuple[float, float]:
    """Bornes ``(début, fin)`` d'une journée civile en epoch (UTC local)."""
    start = datetime(day.year, day.month, day.day).timestamp()
    return start, start + 86_400


def previous_day(day: date) -> date:
    return day - timedelta(days=1)
