"""
Score d'attaquant : corrélation des alertes par IP sur une fenêtre longue.

Chaque alerte (scan, rafale, désynchronisation…) crédite la source d'un
point. On agrège sur ``rules.score_window`` (10 min par défaut) pour
remonter un **top des sources suspectes** : une IP qui déclenche
beaucoup de règles différentes est plus suspecte qu'une seule alerte
isolée (souvent un faux positif).

Mémoire bornée : les horodatages par IP sont purgés hors fenêtre, et le
nombre d'IP suivies est limité (éviction FIFO) — un scanner de /16 ne
fait pas croître la table sans limite.

**Logique pure** : aucune dépendance à l'interface ni à Discord.
"""
from __future__ import annotations

from .rules import DEFAULT_RULES, RuleSet

MAX_TRACKED_IPS = 10_000


class AttackerScore:
    """Compte les alertes par IP source sur une fenêtre glissante."""

    def __init__(self, rules: RuleSet = DEFAULT_RULES):
        self.rules = rules
        self._events: dict[str, list[float]] = {}

    # ------------------------------------------------------------------
    def credit(self, src_ip: str, now: float) -> None:
        """Ajoute une alerte au score de ``src_ip``."""
        if src_ip not in self._events and len(self._events) >= MAX_TRACKED_IPS:
            # Éviction FIFO : mémoire bornée sous scan de masse.
            self._events.pop(next(iter(self._events)))
        events = self._events.setdefault(src_ip, [])
        events.append(now)
        # bornage individuel : une IP ne peut pas accumuler plus d'événements
        # que ce que la fenêtre autorise raisonnablement.
        if len(events) > 10_000:
            del events[: len(events) - 10_000]

    def score(self, src_ip: str, now: float) -> int:
        """Nombre d'alertes de ``src_ip`` dans la fenêtre courante."""
        events = self._events.get(src_ip)
        if not events:
            return 0
        window = self.rules.score_window
        fresh = [t for t in events if now - t <= window]
        if len(fresh) != len(events):
            self._events[src_ip] = fresh
        return len(fresh)

    def top(self, now: float, limit: int | None = None) -> list[tuple[str, int]]:
        """Classement ``[(ip, score), ...]`` décroissant (top des suspects)."""
        if limit is None:
            limit = self.rules.score_top
        ranked = []
        for ip in list(self._events):
            score = self.score(ip, now)
            if score:
                ranked.append((ip, score))
            else:
                del self._events[ip]  # fenêtre vide : on oublie l'IP
        ranked.sort(key=lambda item: (-item[1], item[0]))
        return ranked[:limit]

    def purge(self, now: float) -> None:
        """Oublie les IP dont tous les événements sont hors fenêtre."""
        window = self.rules.score_window
        for ip in [
            ip for ip, events in self._events.items()
            if not events or now - events[-1] > window
        ]:
            del self._events[ip]

    def reset(self) -> None:
        """Remet le score à zéro (nouvelle session de capture)."""
        self._events.clear()
