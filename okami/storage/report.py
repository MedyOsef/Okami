"""
Construction des rapports (logique pure : aucune dépendance réseau/UI).

Deux texte produits à partir de données déjà calculées ailleurs :

- ``build_daily_report`` : synthèse Discord d'une journée (alertes, top
  des sources, top des protocoles).
- ``build_dashboard`` : tableau de bord instantané (trafic/s, protocoles,
  sources, uptime, alertes).

Toutes les fonctions sont déterministes et testables avec ``pytest``.
"""
from __future__ import annotations

from datetime import date

_KIND_LABELS = {
    "scan": "règle",
    "ml": "IA",
    "report": "rapport",
}


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    """« 1 alerte » / « 3 alertes » — accords français de base."""
    return singular if count == 1 else (plural or singular + "s")


def _top_lines(ranked: list[tuple[str, int]], label: str,
               limit: int = 5) -> list[str]:
    if not ranked:
        return ["  (aucune donnée)"]
    return [
        f"  {rank}. {value} — {count} {_plural(count, label)}"
        for rank, (value, count) in enumerate(ranked[:limit], start=1)
    ]


def build_daily_report(
    day: date,
    alert_count: int,
    top_sources: list[tuple[str, int]],
    top_kinds: list[tuple[str, int]],
    proto_counts: dict[str, int],
    captured: int = 0,
) -> str:
    """Rapport quotidien : synthèse d'une journée d'activité.

    ``proto_counts`` : compteurs de protocoles de la session en cours
    (TCP/UDP/ICMP/Other) — le top protocole en est déduit.
    """
    lines = [
        f"📊 Rapport quotidien — {day:%d/%m/%Y}",
        f"Alertes : {alert_count} {_plural(alert_count, 'alerte')}"
        + (f" · Paquets capturés : {captured}" if captured else ""),
        "",
        "Top des sources suspectes :",
        *_top_lines(top_sources, "alerte"),
        "",
        "Types d'alerte :",
        *_top_lines(
            [(_KIND_LABELS.get(k, k), n) for k, n in top_kinds],
            "alerte",
        ),
    ]

    protos = sorted(
        ((name, n) for name, n in proto_counts.items() if n),
        key=lambda item: (-item[1], item[0]),
    )
    lines += ["", "Top des protocoles :"]
    lines += _top_lines(protos, "paquet") if protos else ["  (aucune donnée)"]

    if alert_count == 0:
        lines += ["", "✅ Aucune alerte sur la période : trafic calme."]
    return "\n".join(lines)


def build_dashboard(
    packets_total: int,
    kept: int,
    max_packets: int,
    uptime_seconds: float,
    rate_per_s: float,
    proto_counts: dict[str, int],
    top_sources: list[tuple[str, int]],
    alert_count: int,
    ml_alert_count: int = 0,
    ml_flows: int = 0,
    perf: dict | None = None,
) -> str:
    """Tableau de bord instantané affiché dans un popup.

    ``perf`` : copie de ``Metrics.snapshot()`` (temps de traitement, débit,
    mémoire) — section omise si absente ou vide.
    """
    hours, rem = divmod(int(uptime_seconds), 3_600)
    minutes, seconds = divmod(rem, 60)
    protos = sorted(
        ((name, n) for name, n in proto_counts.items() if n),
        key=lambda item: (-item[1], item[0]),
    )
    total_protos = sum(n for _, n in protos)

    def share(count: int) -> str:
        if not total_protos:
            return "—"
        return f"{100 * count / total_protos:.1f} %"

    lines = [
        "📶 Tableau de bord",
        "",
        f"Uptime            : {hours} h {minutes:02d} m {seconds:02d} s",
        f"Débit             : {rate_per_s:.1f} paquets/s",
        f"Paquets           : {packets_total} capturés / {kept} conservés "
        f"(limite {max_packets})",
        f"Alertes           : {alert_count} "
        f"(dont {ml_alert_count} détection(s) IA)",
    ]
    if ml_flows:
        lines.append(f"Flux IA suivis    : {ml_flows}")

    if perf:
        lines += ["", "Performances :"]
        lines.append(
            f"Traitement         : {perf.get('avg_us', 0):.0f} µs/paquet"
            f" (moyenne mobile {perf.get('ewma_us', 0):.0f},"
            f" max {perf.get('max_us', 0):.0f})"
        )
        lines.append(
            f"Débit mesuré       : {perf.get('rate', 0):.0f} paquets/s"
            f" · traités {int(perf.get('processed', 0))}"
            f" / {int(perf.get('packets', 0))} reçus"
        )
        sampled = int(perf.get("sampled_out", 0))
        if sampled:
            lines.append(
                f"Échantillonnés     : {sampled} paquet(s) non traités"
                " (débit élevé)"
            )
        lines.append(f"Mémoire résidente  : {perf.get('memory_mb', 0):.0f} Mo")

    lines += ["", "Protocoles :"]
    if protos:
        lines += [
            f"  {name:<6} {count:>8}  ({share(count)})"
            for name, count in protos
        ]
    else:
        lines.append("  (aucun paquet)")

    lines += ["", "Top des sources d'alerte :"]
    lines += _top_lines(top_sources, "alerte", limit=5)
    return "\n".join(lines)
