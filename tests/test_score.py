"""
Tests unitaires du score d'attaquant (corrélation des alertes par IP).
"""
from okami.detection.rules import RuleSet
from okami.detection.score import AttackerScore

RULES = RuleSet(score_window=100.0, score_top=3)


def _score():
    return AttackerScore(RULES)


def test_credit_increases_score():
    score = _score()
    for _ in range(3):
        score.credit("203.0.113.7", now=100.0)
    assert score.score("203.0.113.7", now=101.0) == 3


def test_events_outside_window_do_not_count():
    score = _score()
    score.credit("203.0.113.7", now=100.0)
    score.credit("203.0.113.7", now=100.0)
    # score_window = 100 s : à t=300, les événements sont expirés.
    assert score.score("203.0.113.7", now=300.0) == 0


def test_top_is_sorted_and_limited():
    score = _score()
    for ip, count in (("203.0.113.1", 2), ("203.0.113.2", 5),
                      ("203.0.113.3", 1), ("203.0.113.4", 3)):
        for _ in range(count):
            score.credit(ip, now=100.0)
    ranked = score.top(now=101.0)
    assert len(ranked) == 3  # score_top
    assert ranked[0] == ("203.0.113.2", 5)
    assert ranked[1] == ("203.0.113.4", 3)
    assert ranked[2] == ("203.0.113.1", 2)


def test_top_drops_expired_ips():
    score = _score()
    score.credit("203.0.113.1", now=100.0)
    assert score.top(now=101.0) == [("203.0.113.1", 1)]
    assert score.top(now=500.0) == []
    assert score._events == {}  # l'IP expirée est oubliée


def test_purge_forgets_old_ips():
    score = _score()
    score.credit("203.0.113.1", now=100.0)
    score.purge(now=1_000.0)
    assert score._events == {}


def test_reset_clears_everything():
    score = _score()
    score.credit("203.0.113.1", now=100.0)
    score.reset()
    assert score.top(now=101.0) == []


def test_max_tracked_ips_is_bounded():
    """Un scan de masse ne fait pas croître la table sans limite."""
    from okami.detection.score import MAX_TRACKED_IPS

    score = _score()
    for i in range(MAX_TRACKED_IPS + 50):
        score.credit(f"10.0.{i // 256}.{i % 256}", now=100.0)
    assert len(score._events) <= MAX_TRACKED_IPS
