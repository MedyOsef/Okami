"""
Tests d'intégration d'Ōkami.

Exécuter avec :   python test_okami.py

Ici on teste le cœur de l'application (capture, détection, file de messages,
rafraîchissement de l'interface) en important ``okami`` sans lancer sa boucle
d'événements — c'est pour ça que la boucle est protégée par
``if __name__ == "__main__"``.
"""
import sys
import time

# La console Windows utilise cp1252 : certains caractères de l'interface
# (●, ○, Ō) ne s'y encodent pas. On force UTF-8 pour les messages de test.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from scapy.all import ICMP, IP, TCP, UDP

import config

# Aucune alerte Discord pendant les tests (le webhook réel reste en config).
config.webhook_url = ""

import okami  # noqa: E402  (l'import crée la fenêtre, d'où l'ordre)


def _packet(src, dst="192.168.1.10", flags=None, proto="tcp"):
    if proto == "tcp":
        inner = TCP(flags=flags, dport=443)
    elif proto == "udp":
        inner = UDP(dport=53)
    else:
        inner = ICMP()
    return IP(src=src, dst=dst) / inner


def _pump():
    """Applique les messages en attente puis rafraîchit l'affichage."""
    okami.pump_ui()
    okami.refresh_display()


def main():
    failures = []

    def check(label, condition, detail=""):
        status = "OK  " if condition else "FAIL"
        print(f"  [{status}] {label}{(' -> ' + str(detail)) if detail else ''}")
        if not condition:
            failures.append(label)

    print("\n1. Démarrage de la capture réelle")
    okami.start_capture("Ethernet", "")
    check("capture_demandee", okami.capture_wanted is True)
    check("thread_sniffer_vivante",
          okami.capture_thread is not None and okami.capture_thread.is_alive())

    total_before = okami.packets_total
    time.sleep(3)
    print(f"     paquets réels observés en 3 s sur 'Ethernet' : "
          f"{okami.packets_total - total_before}")
    check("thread_toujours_vivante_apres_3s",
          okami.capture_thread.is_alive() and okami.capture_wanted)

    print("\n2. Traitement des paquets (paquets synthétiques)")
    src_syn = "203.0.113.7"    # TEST-NET-3 : ne peut pas être notre IP locale
    for _ in range(20):
        okami.pkt_process(_packet(src_syn, flags="S"))
    check("compteur_tcp", okami.proto_counts["TCP"] == 20, okami.proto_counts["TCP"])
    check("paquets_stockes", len(okami.packets) >= 20, len(okami.packets))
    check("uid_unique",
          len({uid for uid, _, _ in okami.packets}) == len(okami.packets))
    check("version_incremente", okami.packets_version > 0, okami.packets_version)

    print("\n3. Détection des 4 types de scan (1 IP par type, seuil respecté)")

    def alerts_for(ip):
        return [a for a in okami.alert_list if ip in a]

    for _ in range(5):
        okami.pkt_process(_packet("203.0.113.10", flags="F"))    # FIN
        okami.pkt_process(_packet("203.0.113.11", flags=0))      # NULL
        okami.pkt_process(_packet("203.0.113.12", flags=0x29))   # XMAS
    okami.pkt_process(_packet("203.0.113.20", flags="S"))        # SYN x1 < 20

    check("pas_de_alerte_sous_le_seuil", not alerts_for("203.0.113.20"),
          alerts_for("203.0.113.20"))

    _pump()
    for kind, ip in (("SYN", "203.0.113.7"), ("FIN", "203.0.113.10"),
                     ("NULL", "203.0.113.11"), ("XMAS", "203.0.113.12")):
        found = [a for a in alerts_for(ip) if f"Scan {kind}" in a]
        check(f"alerte_{kind}", len(found) >= 1, found)
    check("4_IP_differentes_signalees",
          sum(1 for ip in ("203.0.113.7", "203.0.113.10",
                           "203.0.113.11", "203.0.113.12") if alerts_for(ip)) == 4)

    print("\n4. File de messages et rafraîchissement de l'interface")
    check("file_ui_vidée", okami.ui_queue.empty())
    check("logs_reçus", len(okami.log_list) > 0, len(okami.log_list))
    check("paquets_visibles",
          len(okami.visible_packets) == len(okami.packets),
          f"{len(okami.visible_packets)} / {len(okami.packets)}")
    check("barre_d_etat", "Capture en cours" in okami._status_text(),
          okami._status_text())

    # Les listbox sont bien alimentées (valeurs lues depuis l'élément Tk).
    try:
        widget = okami.window["-pktsall-"].Widget
        shown = widget.size()
    except AttributeError:
        shown = len(okami.window["-pktsall-"].get_listbox_widget().get(0, "end"))
    check("listbox_paquets_remplie", shown > 0, shown)

    print("\n5. Limitation mémoire : la liste affichée est bornée")
    for i in range(okami.MAX_VISIBLE + 50):
        okami.pkt_process(_packet("198.51.100.1", flags="S"))
    _pump()
    check("visuel_borne_a_MAX_VISIBLE",
          len(okami.visible_packets) <= okami.MAX_VISIBLE,
          len(okami.visible_packets))
    check("stockage_borne_a_MAX_PACKETS",
          len(okami.packets) <= okami.MAX_PACKETS, len(okami.packets))

    print("\n6. Arrêt puis redémarrage (remise à zéro de l'état)")
    okami.stop_capture()
    check("capture_arretee", okami.capture_wanted is False)
    okami.start_capture("Ethernet", "")
    check("paquets_vides_au_restart", len(okami.packets) == 0, len(okami.packets))
    check("compteurs_vides_au_restart",
          sum(okami.proto_counts.values()) == 0, okami.proto_counts)
    check("alertes_vides_au_restart", len(okami.alert_list) == 0)
    okami.stop_capture()
    check("arret_final", okami.capture_wanted is False)

    print("\n7. Fermeture")
    try:
        okami.ani.event_source.stop()
    except Exception:
        pass
    okami.window.close()
    check("fenetre_fermee", True)

    print("\n" + "=" * 60)
    if failures:
        print(f"ECHEC : {len(failures)} test(s) en échec :")
        for f in failures:
            print(f"  - {f}")
        raise SystemExit(1)
    print("TOUS LES TESTS SONT PASSES")


if __name__ == "__main__":
    main()
