"""
Tests unitaires des mesures de performance (okami.core.metrics).

100 % pur : horodatages simulés, aucun paquet réel.
"""
import time

from okami.core.metrics import Metrics, sample_step


# ------------------------------------------------------------------ échantillonnage
def test_sample_step_below_threshold_is_one():
    assert sample_step(0, 5_000) == 1
    assert sample_step(5_000, 5_000) == 1
    assert sample_step(4_999, 5_000) == 1


def test_sample_step_doubles_with_the_rate():
    # 2x le seuil → un paquet sur 2, 4x → un sur 4, 8x → un sur 8.
    assert sample_step(10_000, 5_000) == 2
    assert sample_step(20_000, 5_000) == 4
    assert sample_step(40_000, 5_000) == 8


def test_sample_step_is_capped():
    assert sample_step(10_000_000, 5_000, max_step=8) == 8
    assert sample_step(10_000_000, 5_000, max_step=16) == 16


def test_sample_step_never_below_one():
    assert sample_step(10_000, 0) == 1      # seuil inutilisable
    assert sample_step(-5, 5_000) == 1


# -------------------------------------------------------------------- compteurs
def test_arrive_and_observe_counters():
    metrics = Metrics()
    for i in range(10):
        metrics.arrive(now=1_000.0 + i * 0.01)
        if i < 8:
            metrics.observe(0.001)   # 8 traités sur 10 reçus
    assert metrics.packets == 10
    assert metrics.processed == 8
    assert metrics.sampled_out == 2


def test_timing_statistics():
    metrics = Metrics()
    metrics.observe(0.001)   # 1 ms
    metrics.observe(0.003)   # 3 ms
    assert metrics.processed == 2
    assert abs(metrics.avg_us - 2_000.0) < 1e-6      # moyenne = 2 ms
    assert metrics.max_us >= 3_000.0                 # pire = 3 ms
    assert 0 < metrics.ewma_us <= 3_000.0            # lissage


def test_ewma_converges_toward_new_values():
    metrics = Metrics()
    for _ in range(200):
        metrics.observe(0.010)    # régime stable à 10 ms
    assert abs(metrics.ewma_us - 10_000.0) < 1.0


def test_rate_bucket_and_staleness():
    metrics = Metrics(now=1_000.0)     # horloge simulée
    start = 1_000.0
    for i in range(50):
        metrics.arrive(now=start + i * 0.01)          # 50 paquets en 0,5 s
    # La fenêtre d'une seconde n'est pas écoulée : pas encore de débit.
    assert metrics.rate == 0.0
    metrics.arrive(now=start + 1.0)                   # 51e à t+1 s
    assert metrics.rate == 51.0                       # 51 paquets / 1 s
    assert metrics.current_rate(now=start + 1.1) == 51.0
    # Plus aucun paquet depuis 2 s : le débit retombe à zéro.
    assert metrics.current_rate(now=start + 5.0) == 0.0


def test_step_uses_current_rate():
    metrics = Metrics(now=1_000.0)     # horloge simulée
    for i in range(10):
        metrics.arrive(now=1_000.0 + i * 0.01)
    metrics.arrive(now=1_001.0)     # clôture la fenêtre : rate ≈ 11/s
    assert metrics.rate > 5
    assert metrics.step(threshold=5) > 1
    assert metrics.step(threshold=10_000) == 1


def test_snapshot_has_all_fields():
    metrics = Metrics()
    metrics.arrive(now=time.time())
    metrics.observe(0.0005)
    snap = metrics.snapshot()
    for key in ("packets", "processed", "sampled_out", "avg_us",
                "ewma_us", "max_us", "rate", "memory_mb"):
        assert key in snap, key
    assert snap["packets"] == 1
    assert snap["processed"] == 1
    assert snap["memory_mb"] > 0.0


def test_fresh_metrics_are_zeroed():
    metrics = Metrics()
    assert metrics.avg_us == 0.0
    assert metrics.ewma_us == 0.0
    assert metrics.max_us == 0.0
    assert metrics.sampled_out == 0
    assert metrics.rate == 0.0
