"""
Tests du bannissement (okami.core.ban) : déclencheur combiné, simulation
par défaut (aucune commande exécutée), liste blanche, expiration.

L'exécuteur de commandes est factice dans tous les tests : le pare-feu
réel n'est jamais touché.
"""
from okami.core.ban import (
    BanEngine,
    ban_command,
    is_whitelisted,
    parse_whitelist,
    unban_command,
)

IP = "203.0.113.7"


class FakeExecutor:
    def __init__(self, fail: bool = False):
        self.calls: list[list[str]] = []
        self.fail = fail

    def __call__(self, command: list[str]) -> None:
        self.calls.append(list(command))
        if self.fail:
            raise OSError("accès refusé")


def _engine(executor=None, **kwargs):
    kwargs.setdefault("system", "windows")
    return BanEngine(executor=executor or FakeExecutor(), **kwargs)


# ------------------------------------------------------------- liste blanche
def test_parse_whitelist_ip_cidr_and_invalid():
    nets = parse_whitelist(["192.168.1.10", "10.0.0.0/8", "nimporte-quoi", ""])
    assert len(nets) == 2
    assert is_whitelisted("192.168.1.10", nets)
    assert is_whitelisted("10.4.5.6", nets)
    assert not is_whitelisted("203.0.113.7", nets)
    assert not is_whitelisted("pas-une-ip", nets)


def test_whitelisted_ip_is_never_banned():
    engine = _engine(mode="simulate", whitelist=[IP])
    for i in range(20):                       # largement au-delà du burst
        assert engine.record_rule_alert(IP, now=100.0 + i) is None


def test_whitelisted_network_is_never_banned():
    engine = _engine(mode="simulate", whitelist=["203.0.113.0/24"])
    assert engine.record_ml_detection(IP, 0.99, now=100.0) is None
    for i in range(20):
        assert engine.record_rule_alert(IP, now=100.0 + i) is None


# --------------------------------------------------------------- déclencheur
def test_score_plus_ia_triggers_simulated_ban():
    executor = FakeExecutor()
    engine = _engine(executor=executor, mode="simulate")
    for i in range(5):                        # score_threshold = 5
        assert engine.record_rule_alert(IP, now=100.0 + i) is None
    decision = engine.record_ml_detection(IP, 0.97, now=106.0)
    assert decision is not None
    assert decision.mode == "simulate" and decision.reason == "score+ia"
    assert decision.rule_alerts == 5 and decision.ia_proba == 0.97
    assert decision.executed is False         # simulation : rien n'est lancé
    assert executor.calls == []
    assert decision.command[:2] == ["netsh", "advfirewall"]


def test_score_without_ia_does_not_trigger():
    engine = _engine(mode="simulate")
    for i in range(10):                       # >= 5 mais aucune IA
        assert engine.record_rule_alert(IP, now=100.0 + i) is None


def test_ia_without_score_does_not_trigger():
    engine = _engine(mode="simulate")
    assert engine.record_ml_detection(IP, 0.99, now=100.0) is None
    assert engine.record_rule_alert(IP, now=101.0) is None   # 1 seule alerte


def test_ia_below_proba_threshold_does_not_trigger():
    engine = _engine(mode="simulate", ia_proba=0.95)
    for i in range(5):
        engine.record_rule_alert(IP, now=100.0 + i)
    assert engine.record_ml_detection(IP, 0.80, now=106.0) is None


def test_burst_triggers_without_ia():
    engine = _engine(mode="simulate", burst_threshold=15)
    decision = None
    for i in range(15):
        decision = engine.record_rule_alert(IP, now=100.0 + i)
    assert decision is not None and decision.reason == "burst"
    assert decision.rule_alerts == 15


def test_old_alerts_fall_out_of_window():
    engine = _engine(mode="simulate", window=10.0)
    for i in range(5):
        engine.record_rule_alert(IP, now=100.0 + i)
    # 20 s plus tard : les 5 alertes sont expirées, l'IA seule ne suffit pas.
    assert engine.record_ml_detection(IP, 0.99, now=120.0) is None


def test_mode_off_never_decides():
    engine = _engine(mode="off")
    for i in range(20):
        assert engine.record_rule_alert(IP, now=100.0 + i) is None


def test_unknown_mode_falls_back_to_simulate():
    engine = _engine(mode="actve")            # faute de frappe
    assert engine.mode == "simulate"


# ------------------------------------------------------------------ cooldown
def test_no_duplicate_decision_during_ban():
    engine = _engine(mode="simulate", burst_threshold=3)
    decisions = [
        engine.record_rule_alert(IP, now=100.0 + i) for i in range(6)
    ]
    assert sum(d is not None for d in decisions) == 1


def test_expiration_is_collected_once():
    engine = _engine(mode="simulate", burst_threshold=3, duration=60.0)
    for i in range(3):
        engine.record_rule_alert(IP, now=100.0 + i)
    assert engine.collect_expired(now=150.0) == []        # pas encore échu
    expired = engine.collect_expired(now=200.0)
    assert len(expired) == 1
    assert expired[0].reason == "expired" and expired[0].ip == IP
    assert expired[0].executed is False                  # simulation
    assert engine.collect_expired(now=201.0) == []        # une seule fois


def test_reset_clears_state():
    engine = _engine(mode="simulate")
    engine.record_rule_alert(IP, now=100.0)
    engine.reset()
    assert engine.tracked() == 0


# ---------------------------------------------------------------- mode actif
def test_active_mode_executes_ban_and_unban():
    executor = FakeExecutor()
    engine = _engine(executor=executor, mode="active",
                     burst_threshold=3, duration=60.0, system="linux")
    for i in range(3):
        decision = engine.record_rule_alert(IP, now=100.0 + i)
    assert decision is not None and decision.executed is True
    assert executor.calls == [["iptables", "-I", "INPUT", "-s", IP,
                                "-j", "DROP"]]

    expired = engine.collect_expired(now=500.0)
    assert len(expired) == 1 and expired[0].executed is True
    assert executor.calls[-1] == ["iptables", "-D", "INPUT", "-s", IP,
                                   "-j", "DROP"]


def test_active_mode_failure_is_reported_not_raised():
    executor = FakeExecutor(fail=True)
    engine = _engine(executor=executor, mode="active", burst_threshold=3)
    for i in range(3):
        decision = engine.record_rule_alert(IP, now=100.0 + i)
    assert decision is not None
    assert decision.executed is False
    assert "accès refusé" in decision.error


# ------------------------------------------------------------------ commandes
def test_ban_commands_per_platform():
    assert ban_command(IP, "windows")[:2] == ["netsh", "advfirewall"]
    assert f"remoteip={IP}" in ban_command(IP, "windows")
    assert ban_command(IP, "linux") == ["iptables", "-I", "INPUT", "-s",
                                         IP, "-j", "DROP"]
    assert ban_command(IP, "darwin") == []


def test_unban_commands_per_platform():
    assert "delete" in unban_command(IP, "windows")
    assert unban_command(IP, "linux")[1] == "-D"
    assert unban_command(IP, "darwin") == []
