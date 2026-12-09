"""
Bannissement des sources suspectes : moteur de décision + pare-feu.

**Simulation par défaut** (``[Ban] mode`` dans ``okami.conf``) :

- ``off``      : aucune décision, aucun audit de bannissement ;
- ``simulate`` : les décisions sont prises, journalisées et auditées,
  mais **aucune commande pare-feu n'est exécutée** ;
- ``active``   : la commande ``netsh`` / ``iptables`` est réellement
  exécutée (droits administrateur requis).

Déclencheur (combinaison recommandée — un signal seul est trop bruyant) :

- ``score_threshold`` alertes de règles dans la fenêtre **et**
  corroboration IA (probabilité ≥ ``ia_proba``), **ou**
- ``burst_threshold`` alertes de règles dans la fenêtre (attaque massive,
  corroboration inutile).

Garde-fous : liste blanche configurable (IP ou CIDR, section ``[Ban]``),
durée limitée avec déblocage automatique, et un cooldown par IP pour ne
pas réauditer la même source pendant toute la durée du bannissement.

**Logique pure** : les horodatages sont injectés (``now``), l'exécution
des commandes passe par un ``executor`` injectable (testé sans toucher
au pare-feu réel).
"""
from __future__ import annotations

import ipaddress
import platform
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

MODES = ("off", "simulate", "active")

# Fenêtre de corrélation par défaut : celle du score d'attaquant (10 min).
DEFAULT_WINDOW = 600.0
MAX_TRACKED_IPS = 10_000


def parse_whitelist(entries: Iterable[str]) -> list:
    """Convertit des entrées « IP » / « CIDR » en réseaux.

    Les entrées invalides sont ignorées (une faute de frappe dans la
    liste blanche ne doit jamais planter la capture).
    """
    networks = []
    for entry in entries:
        entry = entry.strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue
    return networks


def is_whitelisted(ip: str, networks: Iterable) -> bool:
    """True si ``ip`` appartient à l'un des réseaux de la liste blanche."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in net for net in networks)


def ban_command(ip: str, system: str | None = None) -> list[str]:
    """Commande de blocage pour la plateforme donnée (sans l'exécuter)."""
    system = (system or platform.system()).lower()
    if system == "windows":
        return [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name=Okami ban {ip}",
            "dir=in", "action=block", f"remoteip={ip}",
        ]
    if system == "linux":
        return ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
    return []


def unban_command(ip: str, system: str | None = None) -> list[str]:
    """Commande de déblocage symétrique de :func:`ban_command`."""
    system = (system or platform.system()).lower()
    if system == "windows":
        return [
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name=Okami ban {ip}",
        ]
    if system == "linux":
        return ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
    return []


def _run(command: list[str]) -> None:
    """Exécuteur par défaut : lance la commande, tolère l'échec."""
    subprocess.run(command, check=False, timeout=10, capture_output=True)


@dataclass
class BanDecision:
    """Une décision de bannissement (réelle ou simulée), auditable."""

    ip: str
    at: float
    expires_at: float
    mode: str                     # "simulate" ou "active"
    reason: str                   # "score+ia" ou "burst"
    rule_alerts: int              # alertes de règles dans la fenêtre
    ia_proba: float | None        # meilleure probabilité IA vue
    command: list[str] = field(default_factory=list)
    executed: bool = False        # True seulement en mode "active" réussi
    error: str = ""


@dataclass
class _SourceState:
    rule_times: list[float] = field(default_factory=list)
    ia_events: list[tuple[float, float]] = field(default_factory=list)
    banned_until: float | None = None


class BanEngine:
    """Décide des bannissements et les applique selon le mode configuré."""

    def __init__(
        self,
        mode: str = "simulate",
        score_threshold: int = 5,
        burst_threshold: int = 15,
        ia_proba: float = 0.95,
        duration: float = 3_600.0,
        window: float = DEFAULT_WINDOW,
        whitelist: Iterable[str] = (),
        executor: Callable[[list[str]], None] | None = None,
        system: str | None = None,
    ):
        self.mode = mode if mode in MODES else "simulate"
        self.score_threshold = max(1, score_threshold)
        self.burst_threshold = max(1, burst_threshold)
        self.ia_proba = min(1.0, max(0.0, ia_proba))
        self.duration = max(1.0, duration)
        self.window = max(1.0, window)
        self.whitelist = parse_whitelist(whitelist)
        self._executor = executor or _run
        self._system = system
        self._states: dict[str, _SourceState] = {}

    # ------------------------------------------------------------------
    def _state(self, ip: str) -> _SourceState:
        if ip not in self._states and len(self._states) >= MAX_TRACKED_IPS:
            self._states.pop(next(iter(self._states)))   # éviction FIFO
        return self._states.setdefault(ip, _SourceState())

    def _prune(self, state: _SourceState, now: float) -> None:
        state.rule_times = [
            t for t in state.rule_times if now - t <= self.window
        ]
        state.ia_events = [
            ev for ev in state.ia_events if now - ev[0] <= self.window
        ]

    def _best_ia(self, state: _SourceState) -> float | None:
        if not state.ia_events:
            return None
        return max(proba for _, proba in state.ia_events)

    # ------------------------------------------------------------------
    def record_rule_alert(self, ip: str, now: float) -> BanDecision | None:
        """Enregistre une alerte de règle ; retourne la décision éventuelle."""
        if self.mode == "off" or is_whitelisted(ip, self.whitelist):
            return None
        state = self._state(ip)
        self._prune(state, now)
        state.rule_times.append(now)
        return self._maybe_decide(ip, state, now)

    def record_ml_detection(self, ip: str, proba: float,
                            now: float) -> BanDecision | None:
        """Enregistre une détection IA ; retourne la décision éventuelle."""
        if self.mode == "off" or is_whitelisted(ip, self.whitelist):
            return None
        state = self._state(ip)
        self._prune(state, now)
        state.ia_events.append((now, float(proba)))
        return self._maybe_decide(ip, state, now)

    def _maybe_decide(self, ip: str, state: _SourceState,
                      now: float) -> BanDecision | None:
        if state.banned_until is not None and now < state.banned_until:
            return None                       # déjà banni/simulé : pas de doublon
        alerts = len(state.rule_times)
        ia = self._best_ia(state)
        if alerts >= self.burst_threshold:
            reason = "burst"
        elif (
            alerts >= self.score_threshold
            and ia is not None and ia >= self.ia_proba
        ):
            reason = "score+ia"
        else:
            return None

        decision = BanDecision(
            ip=ip, at=now, expires_at=now + self.duration,
            mode=self.mode, reason=reason, rule_alerts=alerts,
            ia_proba=ia, command=ban_command(ip, self._system),
        )
        state.banned_until = decision.expires_at
        if self.mode == "active" and decision.command:
            try:
                self._executor(decision.command)
                decision.executed = True
            except Exception as exc:  # pas d'admin, commande absente…
                decision.error = str(exc)
        return decision

    # ------------------------------------------------------------------
    def collect_expired(self, now: float) -> list[BanDecision]:
        """Bannissements échus : déblocage (si réel) + audit de fin.

        En mode simulation, retourne quand même les décisions pour que
        l'appelant les journalise (« le blocage simulé de X a expiré »).
        """
        expired: list[BanDecision] = []
        for ip, state in list(self._states.items()):
            if state.banned_until is None or now < state.banned_until:
                continue
            decision = BanDecision(
                ip=ip, at=now, expires_at=state.banned_until,
                mode=self.mode, reason="expired",
                rule_alerts=len(state.rule_times),
                ia_proba=self._best_ia(state),
                command=unban_command(ip, self._system),
            )
            state.banned_until = None
            self._prune(state, now)
            if not state.rule_times and not state.ia_events:
                del self._states[ip]
            if self.mode == "active" and decision.command:
                try:
                    self._executor(decision.command)
                    decision.executed = True
                except Exception as exc:
                    decision.error = str(exc)
            expired.append(decision)
        return expired

    def reset(self) -> None:
        """Remet l'état à zéro (nouvelle session de capture)."""
        self._states.clear()

    def tracked(self) -> int:
        """Nombre de sources suivies (borné, cf. MAX_TRACKED_IPS)."""
        return len(self._states)
