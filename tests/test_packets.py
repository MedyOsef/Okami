"""
Tests unitaires du stockage de paquets (okami.core.packets).

Aucune fenêtre, aucune capture : mémoire bornée et thread-safety.
"""
import threading

from okami.core.packets import PacketStore


def test_append_increments_counters():
    store = PacketStore(max_packets=10)
    for i in range(5):
        full = store.append(i, f"ligne {i}", pkt=object())
        assert full is False
    assert len(store) == 5
    assert store.total == 5
    assert store.version == 5


def test_memory_is_bounded():
    """Au-delà de maxlen, les plus anciens paquets sont écartés."""
    store = PacketStore(max_packets=10)
    for i in range(25):
        full = store.append(i, f"ligne {i}", pkt=i)
        if i >= 10:
            assert full is True, "la mémoire doit signaler la saturation"
    assert len(store) == 10
    assert store.total == 25, "le total de session continue de compter"
    # Seuls les 10 plus récents sont conservés.
    uids = [uid for uid, _, _ in store.snapshot()]
    assert uids == list(range(15, 25))


def test_snapshot_limit_and_copy():
    store = PacketStore(max_packets=100)
    for i in range(20):
        store.append(i, f"ligne {i}", pkt=i)
    recent = store.snapshot(limit=5)
    assert len(recent) == 5
    assert [uid for uid, _, _ in recent] == list(range(15, 20))
    # La copie n'est pas affectée par la suite.
    store.append(99, "ligne 99", pkt=99)
    assert len(recent) == 5


def test_clear_resets_session():
    store = PacketStore(max_packets=10)
    for i in range(3):
        store.append(i, f"ligne {i}", pkt=i)
    version_before = store.version
    store.clear()
    assert len(store) == 0
    assert store.total == 0
    assert store.version > version_before, "clear doit déclencher l'interface"


def test_concurrent_appends_are_counted():
    """Écritures depuis plusieurs threads : aucun paquet perdu."""
    store = PacketStore(max_packets=1_000)
    errors = []

    def worker(n):
        try:
            for i in range(100):
                store.append(n * 100 + i, "ligne", pkt=None)
        except Exception as exc:  # pragma: no cover - échec = test raté
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    assert store.total == 500
    assert len(store) == 500
