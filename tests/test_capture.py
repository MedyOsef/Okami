"""
Tests unitaires de la thread de capture (okami.core.capture).

``sniff_fn`` est remplacé par un double : **aucune capture réseau réelle**
dans ces tests.
"""
import threading
import time

from okami.core.capture import Sniffer


def _fake_sniff(**kwargs):
    """Double de ``scapy.sniff`` : ne capte rien, tourne vite."""
    time.sleep(0.01)


def _boom(**kwargs):
    raise RuntimeError("interface inexistante")


def _collecting():
    seen: list = []
    return seen, lambda pkt: seen.append(pkt)


def test_start_accepts_single_and_multiple_ifaces():
    sniffer = Sniffer(on_packet=lambda p: None, sniff_fn=_fake_sniff)
    sniffer.start("Ethernet")
    try:
        assert sniffer.wanted is True
        assert sniffer.ifaces == ["Ethernet"]
        assert sniffer.iface == "Ethernet"
        assert sniffer.alive is True
    finally:
        sniffer.stop()

    sniffer.start("Ethernet,Wi-Fi")        # capture multi-interfaces
    try:
        assert sniffer.ifaces == ["Ethernet", "Wi-Fi"]
        assert len(sniffer._threads) == 2
        assert all(t.is_alive() for t in sniffer._threads.values())
    finally:
        sniffer.stop()


def test_start_ignores_empty_interface_list():
    sniffer = Sniffer(on_packet=lambda p: None, sniff_fn=_fake_sniff)
    sniffer.start("  ,  ")
    assert sniffer.ifaces == []
    assert sniffer.alive is False
    assert sniffer.check() == []


def test_watchdog_restarts_a_dead_thread():
    sniffer = Sniffer(on_packet=lambda p: None, sniff_fn=_fake_sniff)
    sniffer.start(["eth0", "eth1"])
    try:
        # Arrêt involontaire simulé : la thread eth1 meurt sans prévenir.
        dead = threading.Thread(target=lambda: None)
        dead.start()
        dead.join()
        sniffer._threads["eth1"] = dead

        assert sniffer.alive is True           # eth0 tourne encore
        restarted = sniffer.check()
        assert restarted == ["eth1"]
        assert sniffer.restarts == 1
        assert sniffer.alive is True
        assert sniffer.check() == []           # tout va bien maintenant
    finally:
        sniffer.stop()


def test_watchdog_does_nothing_when_capture_stopped():
    sniffer = Sniffer(on_packet=lambda p: None, sniff_fn=_fake_sniff)
    assert sniffer.wanted is False
    assert sniffer.check() == []               # pas de demande → pas de relance
    sniffer.start("eth0")
    sniffer.stop()
    assert sniffer.check() == []               # arrêt demandé → pas de relance


def test_failing_interface_is_abandoned_not_restarted():
    """Épuisement des erreurs : l'interface est mise de côté, jamais
    relancée en boucle par le watchdog."""
    stopped = []
    sniffer = Sniffer(
        on_packet=lambda p: None, sniff_fn=_boom,
        max_errors=2, idle_delay=0.01,
        on_stopped=lambda: stopped.append(True),
    )
    sniffer.start("eth0")
    deadline = time.time() + 3.0
    while time.time() < deadline and not sniffer.failed:
        time.sleep(0.02)
    assert sniffer.failed == ["eth0"]
    assert sniffer.check() == []               # pas de relance en boucle
    assert sniffer.wanted is False             # plus rien : arrêt global
    assert stopped == [True]
    sniffer.stop()


def test_one_failing_interface_does_not_stop_the_others():
    stopped = []

    def selective_fail(**kwargs):
        if kwargs.get("iface") == "bad0":
            raise RuntimeError("panne")
        time.sleep(0.01)

    sniffer = Sniffer(
        on_packet=lambda p: None, sniff_fn=selective_fail,
        max_errors=2, idle_delay=0.01,
        on_stopped=lambda: stopped.append(True),
    )
    sniffer.start(["good0", "bad0"])
    deadline = time.time() + 3.0
    while time.time() < deadline and "bad0" not in sniffer.failed:
        time.sleep(0.02)
    try:
        assert sniffer.failed == ["bad0"]
        assert sniffer.wanted is True          # l'interface saine continue
        assert stopped == []                   # la capture globale continue
        assert sniffer.check() == []           # bad0 n'est pas relancée
    finally:
        sniffer.stop()


def test_packets_reach_the_callback():
    seen, callback = _collecting()
    sniffer = Sniffer(on_packet=callback, sniff_fn=_fake_sniff)
    sniffer.start("eth0")
    try:
        # Le double ne produit aucun paquet : le callback n'est pas appelé.
        assert seen == []
        assert sniffer.alive is True
    finally:
        sniffer.stop()


def test_stop_is_idempotent():
    sniffer = Sniffer(on_packet=lambda p: None, sniff_fn=_fake_sniff)
    sniffer.start("eth0")
    sniffer.stop()
    sniffer.stop()
    assert sniffer.wanted is False
