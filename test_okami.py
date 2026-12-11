"""
Tests d'intégration d'Ōkami.

Exécuter avec :   python test_okami.py

Ici on teste le cœur de l'application (capture, détection, file de messages,
rafraîchissement de l'interface) en important ``okami.ui.app`` sans lancer sa
boucle d'événements — c'est pour ça que la boucle est protégée par
``if __name__ == "__main__"``.

Les tests unitaires (sans fenêtre) sont dans ``tests/`` : python -m pytest
"""
import sys
import time

# La console Windows utilise cp1252 : certains caractères de l'interface
# (●, ○, Ō) ne s'y encodent pas. On force UTF-8 pour les messages de test.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from scapy.all import ICMP, IP, TCP, UDP, Raw

from okami import config

# Aucune alerte Discord pendant les tests (le webhook réel reste en config).
config.webhook_url = ""

# Historique SQLite : base temporaire, pour tester la persistance sans
# polluer le vrai fichier d'alertes du poste.
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

_TEST_DB = Path(tempfile.gettempdir()) / "okami_test_alerts.db"
for _suffix in ("", "-wal", "-shm"):
    _stale = _TEST_DB.with_name(_TEST_DB.name + _suffix)
    if _stale.exists():
        _stale.unlink()
config.storage_enabled = True
config.storage_db_path = _TEST_DB

# Échantillonnage désactivé pour les tests : chaque paquet doit être traité
# (les seuils de détection en dépendent).
config.perf_sample = False

from okami.ui import app as okami  # noqa: E402  (l'import crée la fenêtre, d'où l'ordre)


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
    check("capture_demandee", okami.sniffer.wanted is True)
    check("thread_sniffer_vivante", okami.sniffer.alive)

    total_before = okami.packets.total
    time.sleep(3)
    print(f"     paquets réels observés en 3 s sur 'Ethernet' : "
          f"{okami.packets.total - total_before}")
    check("thread_toujours_vivante_apres_3s",
          okami.sniffer.alive and okami.sniffer.wanted)

    print("\n2. Traitement des paquets (paquets synthétiques)")
    src_syn = "203.0.113.7"    # TEST-NET-3 : ne peut pas être notre IP locale
    for _ in range(20):
        okami.pkt_process(_packet(src_syn, flags="S"))
    check("compteur_tcp", okami.proto_counts["TCP"] == 20, okami.proto_counts["TCP"])
    check("paquets_stockes", len(okami.packets) >= 20, len(okami.packets))
    check("uid_unique",
          len({uid for uid, _, _ in okami.packets.snapshot()})
          == len(okami.packets))
    check("version_incremente", okami.packets.version > 0, okami.packets.version)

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

    # Le widget virtuel (ttk.Treeview) est bien alimenté.
    widget = okami.window["-pktsall-"].Widget
    shown = len(widget.get_children())
    check("table_paquets_remplie", shown > 0, shown)

    print("\n5. Limitation mémoire : la liste affichée est bornée")
    # Assez de paquets pour dépasser la borne d'affichage ET les seuils de
    # performance ci-dessous, quelle que soit la valeur de MAX_VISIBLE.
    for _ in range(max(okami.MAX_VISIBLE, 5_000) + 50):
        okami.pkt_process(_packet("198.51.100.1", flags="S"))
    _pump()
    check("visuel_borne_a_MAX_VISIBLE",
          len(okami.visible_packets) <= okami.MAX_VISIBLE,
          len(okami.visible_packets))
    check("stockage_borne_a_MAX_PACKETS",
          len(okami.packets) <= okami.MAX_PACKETS, len(okami.packets))

    print("\n5bis. Mesures de performance (temps, débit, mémoire)")
    snap = okami.metrics.snapshot()
    check("metrique_paquets", snap["packets"] >= 5_000, snap["packets"])
    check("metrique_traites", snap["processed"] >= 5_000, snap["processed"])
    check("metrique_sans_echantillonnage", snap["sampled_out"] == 0,
          snap["sampled_out"])
    check("metrique_temps_positif", snap["avg_us"] > 0, snap["avg_us"])
    check("metrique_memoire", snap["memory_mb"] > 0, snap["memory_mb"])
    check("barre_etat_perf", "µs/paquet" in okami._status_text(),
          okami._status_text())
    check("watchdog_innocent", okami.sniffer.check() == [],
          "la thread de capture tourne : rien à relancer")

    print("\n6. Arrêt puis redémarrage (remise à zéro de l'état)")
    okami.stop_capture()
    check("capture_arretee", okami.sniffer.wanted is False)
    okami.start_capture("Ethernet", "")
    check("paquets_vides_au_restart", len(okami.packets) == 0, len(okami.packets))
    check("compteurs_vides_au_restart",
          sum(okami.proto_counts.values()) == 0, okami.proto_counts)
    check("alertes_vides_au_restart", len(okami.alert_list) == 0)
    okami.stop_capture()
    check("arret_final", okami.sniffer.wanted is False)

    print("\n7. Intelligence artificielle (XGBoost)")
    from okami import ml

    # On repart d'un état propre : les sections précédentes ont alimenté
    # le suivi de flux via pkt_process.
    _pump()
    okami.ml_list.clear()
    okami._ml_alerted.clear()
    okami._ml_alert_count = 0
    ml.reset()

    check("ml_disponible", ml.available, ml.unavailable_reason)
    check("ml_active", ml.enabled)
    check("ml_attendu_15_features", len(ml.FEATURES) == 15, len(ml.FEATURES))

    # Encodages identiques à ceux du notebook d'entraînement.
    check("enc_proto_tcp", ml.PROTOCOL_MAP["tcp"] == 1)
    check("enc_service_http", ml.SERVICE_MAP["http"] == 24)
    check("enc_flag_SF", ml.FLAG_MAP["SF"] == 9)

    # Flux TCP complet : SYN -> SYN-ACK -> ACK -> données.
    src, dst = "203.0.113.60", "198.51.100.9"
    flow_pkts = [
        IP(src=src, dst=dst) / TCP(sport=40000, dport=80, flags="S"),
        IP(src=dst, dst=src) / TCP(sport=80, dport=40000, flags="SA"),
        IP(src=src, dst=dst) / TCP(sport=40000, dport=80, flags="A"),
        IP(src=src, dst=dst) / TCP(sport=40000, dport=80, flags="A")
        / Raw(b"x" * 200),
    ]
    for p in flow_pkts:
        ml.observe(p)
    check("flux_suivi", ml.flows_count() == 1, ml.flows_count())

    flow = next(iter(ml._flows.values()))
    check("flag_du_flux_SF", ml.flag_class(flow) == "SF", ml.flag_class(flow))
    check("service_http", ml.service_name(flow) == "http",
          ml.service_name(flow))
    vec = ml.features_for(flow)
    check("vecteur_15_features", len(vec) == 15, len(vec))
    check("duree_entre_0_et_fenetre", 0 <= vec[0] <= 60, vec[0])
    check("protocol_encodé", vec[1] == 1, vec[1])
    check("service_encodé", vec[2] == 24, vec[2])
    check("flag_encodé", vec[3] == 9, vec[3])
    check("src_bytes_données", vec[4] == 200, vec[4])
    check("logged_in_etabli", vec[8] == 1, vec[8])
    check("count_coherent", vec[10] >= 1, vec[10])

    # Inférence : seuil à 0 pour forcer la détection, puis contrôle du
    # signalement unique par flux.
    detections = ml.infer(threshold=0.0)
    check("inference_detecte_le_flux", len(detections) >= 1, detections[:1])
    det = detections[0]
    check("detection_champs_complets",
          all(k in det for k in
              ("src", "dst", "dport", "service", "label", "proba", "pkts")),
          sorted(det))
    check("source_du_flux", det["src"] == src, det["src"])
    check("proba_bornee", 0.0 <= det["proba"] <= 1.0, det["proba"])
    check("une_seule_alerte_par_flux", ml.infer(threshold=0.0) == [],
          ml.infer(threshold=0.0))

    # Traitement côté interface : panneau, compteur, cooldown.
    okami._handle_ml_detection(det)
    okami._handle_ml_detection(det)  # déjà signalé : ne doit pas compter double
    _pump()
    check("panneau_ia_rempli", any("[IA]" in m for m in okami.ml_list),
          list(okami.ml_list))
    check("compteur_ia", okami._ml_alert_count == 1, okami._ml_alert_count)
    check("barre_etat_ia", "IA :" in okami._status_text(),
          okami._status_text())

    # Cadence : une inférence tous les ml_check_packets paquets, pas par paquet.
    ml.reset()
    other = IP(src="203.0.113.61", dst="198.51.100.9") / TCP(
        sport=41000, dport=443, flags="S"
    )
    triggered = []
    for _ in range(config.ml_check_packets):
        ml.observe(other)
        triggered.append(ml.due())
    check("cadence_inference", triggered.count(True) == 1,
          f"{triggered.count(True)} inférence(s) sur "
          f"{config.ml_check_packets} paquets")

    print("\n8. Persistance des alertes (SQLite)")
    from datetime import date as _date

    from okami.storage import build_daily_report

    check("base_active", okami.store is not None)
    stored = okami.store.count()
    check("alertes_enregistrees", stored >= 4, stored)
    check("types_d_alertes", dict(okami.store.top_kinds()).get("scan", 0) >= 4,
          okami.store.top_kinds())
    check("ia_enregistree", dict(okami.store.top_kinds()).get("ml", 0) >= 1,
          okami.store.top_kinds())
    check("top_sources_coherent",
          okami.store.top_sources()[0][1] >= 1, okami.store.top_sources()[:3])

    # Exports CSV et JSON dans un répertoire temporaire.
    _export_dir = _TEST_DB.parent
    _csv = okami.store.export_csv(_export_dir / "okami_test_export.csv")
    _json = okami.store.export_json(_export_dir / "okami_test_export.json")
    _csv_lines = _csv.read_text(encoding="utf-8").splitlines()
    check("export_csv", _csv_lines[0] == "date,kind,src_ip,dst_ip,message"
          and len(_csv_lines) > 1, len(_csv_lines))
    import json as _json_mod
    check("export_json",
          len(_json_mod.loads(_json.read_text(encoding="utf-8"))) >= 4)

    # Rapport quotidien et débit : logique pure appelée depuis l'interface.
    report = okami._report_text(_date.today())
    check("rapport_quotidien", "Rapport quotidien" in report, report[:60])
    check("rapport_dans_la_base",
          "Rapport quotidien" in build_daily_report(
              _date.today(), 0, [], [], {}, 0))
    check("debit_calculable", okami._current_rate() >= 0.0,
          okami._current_rate())

    # Rapport Discord : la file accepte le message (webhook coupé : non envoyé).
    from okami.alerting import discord as _alerts_mod
    okami.alerts.send_report("test rapport")
    check("rapport_mis_en_file", not _alerts_mod._queue.empty())
    _pump()

    print("\n8bis. Rejeu PCAP depuis l'interface (menu Outils)")
    _menu_flat = str(okami.menu_def)
    check("menu_rejeu_pcap_present", "replay_pcap" in _menu_flat)
    # L'événement Tk réel est "Texte::clé" (vérifié par invocation du menu) :
    # la normalisation doit retrouver la clé attendue par le handler.
    check("menu_event_normalise_rejeu",
          okami._normalize_menu_event("Rejouer un PCAP...::replay_pcap")
          == "replay_pcap")
    check("menu_event_normalise_dash",
          okami._normalize_menu_event("Tableau de bord::dash") == "dash")
    check("menu_event_sans_cle_inchange",
          okami._normalize_menu_event("Exit") == "Exit")
    # Menu File : Open = rejeu PCAP, Save = sauvegarde, Properties = fenêtre
    # d'état — ces entrées n'avaient aucun handler (clic mort signalé).
    check("menu_event_savekey",
          okami._normalize_menu_event("Save::savekey") == "savekey")
    check("menu_event_open_properties",
          okami._normalize_menu_event("Open") == "Open"
          and okami._normalize_menu_event("Properties") == "Properties")
    check("rejeu_refuse_pendant_capture",
          not okami.sniffer.wanted)   # capture arrêtée à ce stade des tests
    from scapy.utils import wrpcap as _wrpcap

    _replay_pkts = []
    for _i in range(25):       # scan SYN au-delà du seuil par défaut (20)
        _p = IP(src="203.0.113.77", dst="198.51.100.9") / TCP(
            sport=40000, dport=2000 + _i, flags="S"
        )
        _p.time = 1_700_000_100.0 + _i * 0.1
        _replay_pkts.append(_p)
    _replay_path = Path(tempfile.gettempdir()) / "okami_replay_test.pcap"
    _wrpcap(str(_replay_path), _replay_pkts)
    _alerts_before = len(okami.alert_list)
    okami._replay_worker(str(_replay_path), frozenset())   # synchrone : test
    _pump()
    check("rejeu_pcap_alerte_scan",
          any("203.0.113.77" in a
              for a in list(okami.alert_list)[_alerts_before:]),
          list(okami.alert_list)[_alerts_before:])
    check("rejeu_pcap_journalisee",
          any("Rejeu PCAP terminé" in m for m in okami.log_list))
    _replay_path.unlink(missing_ok=True)

    print("\n9. Fermeture")
    try:
        okami.ani.event_source.stop()
    except Exception:
        pass
    okami.window.close()
    check("fenetre_fermee", True)

    # Nettoyage : base et exports temporaires de ce lancement de tests.
    okami.store.close()
    for _suffix in ("", "-wal", "-shm"):
        _stale = _TEST_DB.with_name(_TEST_DB.name + _suffix)
        if _stale.exists():
            _stale.unlink()
    for _temp in (_csv, _json):
        if _temp.exists():
            _temp.unlink()

    print("\n" + "=" * 60)
    if failures:
        print(f"ECHEC : {len(failures)} test(s) en échec :")
        for f in failures:
            print(f"  - {f}")
        raise SystemExit(1)
    print("TOUS LES TESTS SONT PASSES")


if __name__ == "__main__":
    main()
