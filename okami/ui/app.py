"""
Interface graphique d'Ōkami et orchestration (FreeSimpleGUI + Matplotlib).

Ce module est le seul à ouvrir une fenêtre : la logique métier vit dans
``okami.core`` (stockage, capture), ``okami.detection`` (règles) et
``okami.ml`` (inférence) — importables et testables sans interface.

Règle d'or : la thread de capture ne touche jamais directement à l'interface
Tk (non thread-safe). Elle dépose ses messages dans ``ui_queue`` ; seule la
boucle d'événements principale les applique via ``pump_ui()`` /
``refresh_display()``.
"""
import platform
import queue
import socket
import threading
import time
from collections import deque
from datetime import date, datetime

# FreeSimpleGUI est le fork gratuit (LGPL) de PySimpleGUI. La version
# PySimpleGUI 5 installée ici refuse de démarrer : licence expirée.
import FreeSimpleGUI as sg
import matplotlib.animation as animation
import matplotlib.pyplot as plt
import psutil
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from PIL import Image
from scapy.arch import get_if_list
from scapy.layers.inet import ICMP, TCP, UDP

from .. import config, ml
from ..alerting import channels as notify
from ..alerting import discord as alerts
from ..core import (
    BanEngine,
    Metrics,
    PacketStore,
    PcapRotator,
    Sniffer,
    replay_file,
    write_capture,
)
from ..detection import (
    AttackerScore,
    DesyncDetector,
    FloodDetector,
    ReconDetector,
    RuleSet,
    ScanDetector,
)
from ..storage import build_daily_report, build_dashboard, default_store

logger = config.setup_logging()

# ---------------------------------------------------------------------------
# Limites : l'application doit rester stable sur des captures longues.
# ---------------------------------------------------------------------------
MAX_PACKETS = 20_000   # paquets conservés en mémoire (export .pcap)
MAX_VISIBLE = 2_000    # lignes affichées (l'export/stockage reste complet)
MAX_ALERTS = 500       # alertes affichées
MAX_LOGS = 500         # entrées affichées dans la zone de logs
MAX_ML = 500           # détections IA affichées dans le panneau dédié
UI_REFRESH_MS = 250    # cadence de rafraîchissement de l'interface
TABLE_REFRESH_S = 1.0  # rendu de la table au plus une fois par seconde
SNIFF_TIMEOUT = 1      # s : permet d'arrêter la capture sans attendre un paquet
MAX_SNIFF_ERRORS = 5   # erreurs consécutives avant abandon

# Seuils des règles (source unique : okami.conf [Rules] → RuleSet).
RULES = RuleSet.from_config()
TIME_WINDOW = RULES.window
PURGE_EVERY = RULES.purge_every

# ---------------------------------------------------------------------------
# État partagé
# ---------------------------------------------------------------------------
# Écrit par la thread de capture, lu par l'interface (verrou interne).
packets = PacketStore(MAX_PACKETS)
# instantané courant des paquets : (uid, ligne, paquet)
visible_packets: list[tuple[int, str, object]] = []
# lignes réellement présentes dans la table (le rendu est limité à 1 Hz) :
# le clic « détail » doit indexer CETTE liste, pas l'instantané courant.
rendered_packets: list[tuple[int, str, object]] = []

# Écrit et lu PAR L'INTERFACE UNIQUEMENT (aucun verrou nécessaire).
log_list: deque[str] = deque(maxlen=MAX_LOGS)
alert_list: deque[str] = deque(maxlen=MAX_ALERTS)
ml_list: deque[str] = deque(maxlen=MAX_ML)  # détections IA (panneau « MENACES IA »)
_logs_dirty = False
_alerts_dirty = False
_ml_dirty = False

# Messages produits par la thread de capture -> appliqués par l'interface.
ui_queue: "queue.Queue[tuple]" = queue.Queue()

# Compteurs de protocoles : mis à jour à l'arrivée, lus par le graphe (O(1)).
proto_counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0}

# Détecteurs de règles (logique pure dans okami.detection) : chacun
# retourne [(src, dst, message), ...] — l'interface ne fait que afficher.
detector = ScanDetector(RULES)          # scans SYN / FIN / NULL / XMAS
recon = ReconDetector(RULES)            # scan UDP, ping sweep, ARP, port 0
floods = FloodDetector(RULES)           # rafales par taux (paquets/s)
desync = DesyncDetector(RULES)          # drapeaux impossibles, ACK spoilés
RULE_DETECTORS = (detector, recon, floods, desync)

# Score d'attaquant : corrèle toutes les alertes par IP (fenêtre longue).
attacker_score = AttackerScore(RULES)

# Bannissement des sources suspectes ([Ban]) : simulation par défaut —
# les décisions sont auditées, le pare-feu n'est touché qu'en mode "active".
ban_engine = BanEngine(
    mode=config.ban_mode,
    score_threshold=config.ban_score_threshold,
    burst_threshold=config.ban_burst_threshold,
    ia_proba=config.ban_ia_proba,
    duration=config.ban_duration,
    window=RULES.score_window,
    whitelist=config.ban_whitelist,
)
if len(ban_engine.whitelist) != len(config.ban_whitelist):
    logger.warning(
        "Liste blanche [Ban] : entrées invalides ignorées (%d retenue(s) "
        "sur %d). IP ou CIDR attendu, séparés par des virgules.",
        len(ban_engine.whitelist), len(config.ban_whitelist),
    )

# Historique des alertes (SQLite, section [Storage]) : écrit par la thread
# de capture, lu par l'interface (exports, tableau de bord, rapport).
store = default_store()

# Rotation PCAP (section [Pcap]) : écriture disque asynchrone, file bornée —
# ``None`` si la rotation est désactivée dans okami.conf.
pcap_rotator = (
    PcapRotator(
        config.pcap_rotate_dir,
        max_bytes=config.pcap_rotate_max_mb * 1_048_576,
        logger=logger,
    )
    if config.pcap_rotate_enabled
    else None
)

# Mesures de performance : temps de traitement, débit, échantillonnage.
metrics = Metrics()

# IPs locales des interfaces en cours de capture (jamais en alerte).
local_sources: set[str] = set()

# Watchdog des threads de capture (dernier contrôle effectué).
_last_watchdog = 0.0

# Horloge de session : uptime et débit du tableau de bord.
_started_at = time.time()
_rate_samples: deque[tuple[float, int]] = deque(maxlen=120)
_last_store_purge = 0.0
_last_report_day: date | None = None  # dernier jour de rapport Discord envoyé

# Détection IA : alertes émises par flux (une par flux, puis cooldown).
_ml_alerted: dict[tuple[str, str, int], float] = {}
_ml_alert_count = 0
_purge_counter = 0
_packet_uid = 0
_pkt_limit_warned = False
active_iface: str | None = None
_capture_all = False   # case « Toutes les interfaces » cochée ?

# Cache de l'adresse IP locale : on n'interroge psutil qu'une fois par iface.
_host_ip_cache: dict[str, str | None] = {}


# ---------------------------------------------------------------------------
# Utilitaires
# ---------------------------------------------------------------------------
def resize_image(image_path, new_width, new_height):
    """Redimensionne le logo et renvoie le chemin du fichier produit.

    Le fichier vit dans ``config.log_dir`` (toujours inscriptible, même
    avec ``pip install`` — jamais dans le dossier d'installation).
    """
    image = Image.open(image_path)
    image = image.resize((new_width, new_height))
    target = config.log_dir / "resized_image.png"
    image.save(str(target))
    return str(target)


def get_host_ip(interface):
    """Adresse IPv4 d'une interface, ou ``None`` si elle n'en a pas."""
    for address in psutil.net_if_addrs().get(interface, []):
        if address.family == socket.AF_INET:
            return address.address
    return None


def _host_ip(interface):
    """Version mise en cache de :func:`get_host_ip`."""
    if interface not in _host_ip_cache:
        _host_ip_cache[interface] = get_host_ip(interface)
    return _host_ip_cache[interface]


def add_log(message):
    """Journalise et transmet le message à l'interface. Thread-safe."""
    logger.info(message)
    ui_queue.put(("log", f"{datetime.now():%Y-%m-%d %H:%M:%S} - {message}"))


# ---------------------------------------------------------------------------
# Interfaces réseau et interface graphique
# ---------------------------------------------------------------------------
if platform.system() == "Windows":
    import scapy.arch.windows as scpwinarch

    ifaces = [
        str(x["name"])
        for x in scpwinarch.get_windows_if_list()
        if len(str(x["name"])) <= 26
    ]
else:
    ifaces = get_if_list()

if not ifaces:
    sg.popup_error(
        "Aucune interface réseau détectée.\n"
        "Relancez Ōkami en administrateur et vérifiez "
        "l'installation de Npcap/libpcap.",
        title="Ōkami",
    )
    raise SystemExit(1)

# Interface par défaut : celle de okami.conf si elle existe, sinon la première.
capiface = config.interface if config.interface in ifaces else ifaces[0]

# Logo (chemins absolus : l'application fonctionne quel que soit le dossier
# depuis lequel elle est lancée ; les assets font partie du package).
logo_source = config.PACKAGE_DIR / "assets" / "logo-7.png"
if logo_source.exists():
    logo_file = resize_image(logo_source, 110, 110)
else:
    logo_file = ""

sg.theme("DarkGrey15")

# Palette « noir profond » (09/12/2026, ajustée après retours) : fond
# #121212 raccord avec le logo noir, panneaux à peine relevés, accent bleu.
UI_BG = "#121212"        # fond fenêtre / éditeur (noir du logo)
UI_PANEL = "#1a1a1a"     # panneaux (cadres)
UI_PANEL2 = "#232323"    # barre de statut, champs
UI_BORDER = "#2e2e2e"    # bordures discrètes
UI_TEXT = "#e6e6e6"      # texte principal
UI_MUTED = "#9d9d9d"     # texte secondaire
UI_ACCENT = "#0e639c"    # bleu VS Code (bouton principal)
UI_ACCENT_D = "#094771"  # sélection
UI_DANGER = "#f48771"    # alertes (rouge VS Code)
UI_AMBER = "#d7ba7d"     # détections IA
UI_BLUE = "#9cdcfe"      # paquets (bleu clair VS Code)
UI_FONT = ("Segoe UI", 10)
UI_FONT_B = ("Segoe UI", 10, "bold")
UI_MONO = ("Consolas", 9)

menu_def = [
    ["&File", ["&Open", "&Save::savekey", "---", "&Properties", "E&xit"]],
    [
        "&Outils",
        [
            "&Tableau de bord::dash",
            "&Top des sources suspectes::topatk",
            "---",
            "Re&jouer un PCAP...::replay_pcap",
            "---",
            "&Exporter les alertes (CSV)::exp_csv",
            "&Exporter les alertes (JSON)::exp_json",
            "---",
            "&Rapport quotidien maintenant::report_now",
        ],
    ],
    ["&Help", ["&À propos de Okami"]],
]

logo_element = (
    sg.Image(filename=logo_file)
    if logo_file
    else sg.Text("", pad=((0, 0), 0))
)

layout = [
    [
        sg.Menu(
            menu_def,
            background_color=UI_PANEL,
            text_color=UI_TEXT,
            font=UI_FONT,
        )
    ],
    [
        sg.Frame(
            "Capture",
            [
                [
                    sg.Text("Interface :", font=UI_FONT_B,
                            background_color=UI_PANEL),
                    sg.Combo(
                        values=ifaces,
                        readonly=True,
                        key="-COMBO-",
                        enable_events=True,
                        default_value=capiface,
                        text_color=UI_TEXT,
                        background_color=UI_BORDER,
                        font=UI_FONT,
                    ),
                    sg.Checkbox(
                        "Toutes les interfaces",
                        key="-allif-",
                        enable_events=True,
                        default=False,
                        text_color=UI_TEXT,
                        background_color=UI_PANEL,
                        font=UI_FONT,
                    ),
                    sg.Text("Filtre BPF :", font=UI_FONT_B,
                            background_color=UI_PANEL, pad=((16, 0), 0)),
                    sg.Input(
                        key="-FILTERED-",
                        size=(64, 1),
                        font=UI_MONO,
                        default_text="",
                        text_color=UI_TEXT,
                        background_color=UI_PANEL2,
                        expand_x=True,
                    ),
                    sg.Button(
                        "Appliquer",
                        key="-apply-",
                        button_color=(UI_TEXT, UI_PANEL2),
                        font=UI_FONT_B,
                    ),
                ],
                [
                    sg.Button(
                        "▶  Démarrer",
                        key="-startcap-",
                        button_color=("#ffffff", UI_ACCENT),
                        font=UI_FONT_B,
                        size=(14, None),
                    ),
                    sg.Button(
                        "■  Arrêter",
                        key="-stopcap-",
                        button_color=(UI_TEXT, UI_PANEL2),
                        font=UI_FONT_B,
                        size=(14, None),
                        disabled=True,
                    ),
                    sg.Button(
                        "Enregistrer la capture…",
                        key="-savepcap-",
                        button_color=(UI_TEXT, UI_PANEL2),
                        font=UI_FONT_B,
                        disabled=True,
                    ),
                    sg.Push(background_color=UI_PANEL),
                    logo_element,
                ],
            ],
            background_color=UI_PANEL,
            relief="flat",
            title_color=UI_TEXT,
            font=UI_FONT_B,
            expand_x=True,
        )
    ],
    [
        sg.Frame(
            "Paquets capturés",
            [
                [
                    # Widget virtuel (ttk.Treeview) : des milliers de lignes
                    # sans reconstruction complète — voir lot 8 de la ROADMAP.
                    sg.Table(
                        values=[],
                        headings=["Paquet capturé (résumé — horodatage)"],
                        key="-pktsall-",
                        enable_events=True,
                        auto_size_columns=False,
                        col_widths=[104],
                        num_rows=13,
                        font=UI_MONO,
                        text_color=UI_BLUE,
                        justification="left",
                        background_color=UI_BG,
                        alternating_row_color=UI_PANEL,
                        selected_row_colors=("#ffffff", UI_ACCENT_D),
                        expand_x=True,
                        expand_y=True,
                    )
                ]
            ],
            background_color=UI_PANEL,
            relief="flat",
            title_color=UI_TEXT,
            font=UI_FONT_B,
            expand_x=True,
            expand_y=True,
        ),
        sg.Frame(
            "Alertes",
            [
                [
                    sg.Listbox(
                        key="-alerts-",
                        size=(80, 13),
                        font=UI_MONO,
                        values=[],
                        enable_events=True,
                        text_color=UI_DANGER,
                        background_color=UI_BG,
                        expand_x=True,
                        expand_y=True,
                    )
                ]
            ],
            background_color=UI_PANEL,
            relief="flat",
            title_color=UI_DANGER,
            font=UI_FONT_B,
            expand_x=True,
            expand_y=True,
        ),
    ],
    [
        sg.Frame(
            "Protocoles en direct",
            [[sg.Canvas(key="-CANVAS-", size=(440, 260), expand_x=True)]],
            background_color=UI_PANEL,
            relief="flat",
            title_color=UI_TEXT,
            font=UI_FONT_B,
            expand_x=True,
        ),
        sg.Frame(
            "Journaux",
            [
                [
                    sg.Listbox(
                        key="-logs-",
                        size=(66, 17),
                        font=UI_MONO,
                        values=[],
                        enable_events=True,
                        text_color=UI_TEXT,
                        background_color=UI_BG,
                        expand_x=True,
                    )
                ]
            ],
            background_color=UI_PANEL,
            relief="flat",
            title_color=UI_TEXT,
            font=UI_FONT_B,
            expand_x=True,
        ),
        sg.Frame(
            "Menaces IA (XGBoost)",
            [
                [
                    sg.Listbox(
                        key="-ml-",
                        size=(46, 17),
                        font=UI_MONO,
                        values=[],
                        enable_events=True,
                        text_color=UI_AMBER,
                        background_color=UI_BG,
                        expand_x=True,
                    )
                ]
            ],
            background_color=UI_PANEL,
            relief="flat",
            title_color=UI_AMBER,
            font=UI_FONT_B,
            expand_x=True,
        ),
    ],
    [
        sg.Text(
            "Prêt.",
            key="-STATUS-",
            font=UI_FONT,
            text_color=UI_TEXT,
            background_color=UI_PANEL2,
            expand_x=True,
            pad=((8, 8), (5, 5)),
        )
    ],
]

window = sg.Window(
    "Ōkami",
    layout,
    icon=str(config.PACKAGE_DIR / "assets" / "logo.ico"),
    finalize=True,
    location=(0, 0),
    background_color=UI_BG,
)
window.TKroot.geometry("1480x980")

add_log(f"Okami démarré — journal : {config.log_dir}")
if not config.CONFIG_FILE.exists():
    add_log(
        f"Configuration absente ({config.CONFIG_FILE}) : "
        "réglages par défaut ; copiez okami.conf.example depuis le dépôt "
        "GitHub (MedyOsef/Okami) vers okami.conf pour personnaliser."
    )
if store is not None:
    add_log(
        f"Historique des alertes : {store.db_path} "
        f"(rétention {config.storage_retention_days} j)"
        + (
            f", rapport quotidien à {config.report_hour} h"
            if config.report_hour >= 0 else ""
        )
    )
else:
    add_log("Persistance des alertes désactivée ([Storage] enabled = false).")
if pcap_rotator is not None:
    add_log(
        f"Rotation PCAP : {config.pcap_rotate_dir} "
        f"(fichiers de {config.pcap_rotate_max_mb} Mo)."
    )
if config.webhook_url:
    add_log(f"Alertes Discord activées (webhook via {config.webhook_source}).")
else:
    add_log(
        "Aucun webhook configuré (OKAMI_WEBHOOK_URL ou okami.conf) : "
        "alertes locales uniquement."
    )
_extra_channels = notify.Channels.from_config().active()
if _extra_channels:
    add_log(f"Canaux de notification activés : {', '.join(_extra_channels)}.")
if ml.enabled:
    _ml_mode = (
        "alertes Discord actives" if config.ml_alert
        else "mode observation (affichage uniquement)"
    )
    add_log(
        f"IA XGBoost prête : seuil {config.ml_threshold:.2f}, "
        f"inférence tous les {config.ml_check_packets} paquets, {_ml_mode}."
    )
else:
    add_log(
        "IA indisponible : "
        + (ml.unavailable_reason or "désactivée dans okami.conf ([ML]).")
    )


# ---------------------------------------------------------------------------
# Traitement des paquets (exécuté dans la thread de capture)
# ---------------------------------------------------------------------------
def _count_protocol(pkt):
    if pkt.haslayer(TCP):
        proto_counts["TCP"] += 1
    elif pkt.haslayer(UDP):
        proto_counts["UDP"] += 1
    elif pkt.haslayer(ICMP):
        proto_counts["ICMP"] += 1
    else:
        proto_counts["Other"] += 1


def _record_alert(kind, src_ip, dst_ip, message):
    """Ajoute l'alerte à l'historique SQLite (jamais bloquant, tolérant).

    Appelé depuis la thread de capture : une base de indisponible ne doit
    pas interrompre la capture — on logge et on continue.
    """
    if store is None:
        return
    try:
        store.record(time.time(), kind, src_ip, dst_ip, message)
    except Exception as exc:  # disque plein, base verrouillée, ...
        logger.warning("Écriture de l'alerte impossible : %s", exc)


def _emit_alert(message, src_ip, dst_ip, kind="scan"):
    """Affiche une alerte de règle et la transmet aux canaux (sans bloquer)."""
    ui_queue.put(("alert", message))
    add_log(message)
    _record_alert(kind, src_ip, dst_ip, message)
    alerts.send_message(src_ip, dst_ip)
    notify.notify(notify.format_alert(kind, src_ip, dst_ip))


def _apply_ban_decision(decision):
    """Audite une décision de bannissement : journal, interface, SQLite.

    Thread de capture : tout passe par ``ui_queue``/``add_log`` (jamais
    Tk directement) ; l'enregistrement SQLite est tolérant aux pannes.
    """
    ia = (
        f", IA {decision.ia_proba:.0%}" if decision.ia_proba is not None else ""
    )
    if decision.reason == "expired":
        label = "[BAN SIMULÉ] fin" if decision.mode == "simulate" else "[BAN] fin"
        message = (
            f"{label} : blocage de {decision.ip} expiré"
            f" (durée écoulée, débloquée)"
        )
        kind = "ban_simulated" if decision.mode == "simulate" else "ban"
    elif decision.mode == "simulate":
        message = (
            f"[BAN SIMULÉ] {decision.ip} serait bloquée ({decision.reason})"
            f" — {decision.rule_alerts} alertes{ia}"
            f" (simulation : pare-feu intact)"
        )
        kind = "ban_simulated"
    elif decision.executed:
        message = (
            f"[BAN] {decision.ip} bloquée ({decision.reason})"
            f" — {decision.rule_alerts} alertes{ia}"
        )
        kind = "ban"
    else:
        message = (
            f"[BAN] échec du blocage de {decision.ip} ({decision.reason})"
            f" — {decision.error or 'commande introuvable'}"
        )
        kind = "ban"
    logger.warning(message)
    add_log(message)
    _record_alert(kind, decision.ip, "", message)
    if decision.reason != "expired":
        ui_queue.put(("alert", message))


def _purge_ml_alerts(now):
    """Oublie les alertes IA et le score trop vieux (mémoire bornée)."""
    global _purge_counter, _last_store_purge
    _purge_counter += 1
    if _purge_counter < PURGE_EVERY:
        return
    _purge_counter = 0
    for key in [k for k, ts in _ml_alerted.items() if now - ts > TIME_WINDOW]:
        del _ml_alerted[key]
    attacker_score.purge(now)
    # Bannissements échus (déblocage réel en mode "active", audit sinon).
    for decision in ban_engine.collect_expired(now):
        _apply_ban_decision(decision)
    # Historique SQLite : purge horaire (pas à chaque alerte, trop coûteux).
    if store is not None and now - _last_store_purge > 3_600:
        _last_store_purge = now
        try:
            removed = store.purge(now)
            if removed:
                logger.info("Historique : %d alertes expirées oubliées.", removed)
        except Exception as exc:
            logger.warning("Purge de l'historique impossible : %s", exc)


def pkt_process(pkt):
    """Callback Scapy : range le paquet et lance les détections."""
    global _packet_uid, _pkt_limit_warned

    started = time.perf_counter()
    now = time.time()
    _packet_uid += 1
    _count_protocol(pkt)     # toujours compté : le graphe reste juste
    metrics.arrive(now)      # O(1), même si le paquet n'est pas traité

    # Échantillonnage : au-delà du débit seuil, on ne traite qu'un
    # paquet sur N (détection, affichage, écriture disque ralentissent).
    if config.perf_sample:
        step = metrics.step(config.perf_sample_threshold,
                            config.perf_sample_max_step)
        if step > 1 and _packet_uid % step:
            return

    summary = pkt.summary()
    line = f"[{_packet_uid:06d}] {summary} - {datetime.now():%d/%m/%Y %H:%M:%S}"

    if packets.append(_packet_uid, line, pkt) and not _pkt_limit_warned:
        _pkt_limit_warned = True
        ui_queue.put(
            ("log", f"{datetime.now():%Y-%m-%d %H:%M:%S} - "
                    f"Limite de {MAX_PACKETS} paquets atteinte : "
                    + (
                        "les plus anciens sont écartés "
                        "(la rotation disque les conserve)."
                        if pcap_rotator is not None else
                        "les plus anciens sont écartés "
                        "(l'export .pcap sera tronqué)."
                    ))
        )

    if pcap_rotator is not None:
        pcap_rotator.write(pkt)  # file bornée : jamais bloquant

    # Détection par règles (logique pure, retourne les messages d'alerte).
    for rule_detector in RULE_DETECTORS:
        for src_ip, dst_ip, message in rule_detector.feed(
            pkt, now, local_sources
        ):
            attacker_score.credit(src_ip, now)
            _emit_alert(message, src_ip, dst_ip)
            decision = ban_engine.record_rule_alert(src_ip, now)
            if decision is not None:
                _apply_ban_decision(decision)

    # Intelligence artificielle : suivi du flux puis inférence périodique
    # (une fois tous les ml_check_packets paquets, jamais par paquet).
    if ml.enabled:
        ml.observe(pkt)
        if ml.due():
            for detection in ml.infer():
                _handle_ml_detection(detection)

    _purge_ml_alerts(now)
    metrics.observe(time.perf_counter() - started)


def _handle_ml_detection(detection):
    """Affiche et journalise une détection IA (Discord si ml_alert=true).

    Appelé depuis la thread de capture : tout passe par ``ui_queue``.
    """
    global _ml_alert_count

    src_ip, dst_ip = detection["src"], detection["dst"]
    if src_ip in local_sources:
        return  # notre propre trafic n'est pas une menace

    now = time.time()
    key = (src_ip, dst_ip, detection["dport"])
    last = _ml_alerted.get(key)
    if last is not None and now - last < TIME_WINDOW:
        return  # flux déjà signalé récemment
    _ml_alerted[key] = now
    _ml_alert_count += 1

    # Corroboration IA pour le bannissement (moteur [Ban]) : la proba de
    # cette détection peut compléter le score d'alertes de règles.
    decision = ban_engine.record_ml_detection(src_ip, detection["proba"], now)
    if decision is not None:
        _apply_ban_decision(decision)

    message = (
        f"[IA] {detection['label']} ({detection['proba']:.0%}) — "
        f"{src_ip} → {dst_ip}:{detection['dport']} "
        f"({detection['service']}, {detection['pkts']} paquets)"
    )
    ui_queue.put(("ml", message))
    add_log(message)
    _record_alert("ml", src_ip, dst_ip, message)
    if config.ml_alert:
        alerts.send_message(src_ip, dst_ip, kind="ml", details=detection)
        notify.notify(
            notify.format_alert("ml", src_ip, dst_ip, details=detection)
        )
    else:
        logger.info("Mode observation IA : détection non envoyée sur Discord.")


# ---------------------------------------------------------------------------
# Capture de paquets (thread unique, gérée par okami.core.capture)
# ---------------------------------------------------------------------------
def _on_sniff_error(reason, iface):
    """Message d'erreur de capture, avec un conseil selon la cause."""
    lowered = reason.lower()
    hint = ""
    if "adapter" in lowered or "permission" in lowered or "denied" in lowered:
        hint = (
            " → relancez Ōkami en administrateur "
            "(Npcap/libpcap l'exige) et vérifiez son installation."
        )
    add_log(f"Erreur de capture sur « {iface} » : {reason}{hint}")


def _on_sniff_stopped():
    """La capture s'est arrêtée d'elle-même (trop d'erreurs) : on resynchronise."""
    add_log("Capture interrompue : trop d'erreurs consécutives.")
    ui_queue.put(("stopped", None))


sniffer = Sniffer(
    on_packet=pkt_process,
    on_error=_on_sniff_error,
    on_stopped=_on_sniff_stopped,
    timeout=SNIFF_TIMEOUT,
    max_errors=MAX_SNIFF_ERRORS,
)


def start_capture(iface, bpf_filter):
    """Remet l'état à zéro et démarre la capture sur les interfaces données.

    ``iface`` accepte plusieurs noms séparés par des virgules (capture
    multi-interfaces simultanée).
    """
    global active_iface, _pkt_limit_warned, _purge_counter, _ml_alert_count

    packets.clear()
    alert_list.clear()
    log_list.clear()
    ml_list.clear()
    _rate_samples.clear()  # le compteur repart à zéro : on rebat le débit
    proto_counts.update({"TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0})
    for rule_detector in RULE_DETECTORS:
        rule_detector.reset()
    attacker_score.reset()
    ban_engine.reset()
    _ml_alerted.clear()
    _ml_alert_count = 0
    _pkt_limit_warned = False
    _purge_counter = 0
    ml.reset()
    active_iface = iface

    # IPs locales de chaque interface capturée (exclues des alertes).
    local_sources.clear()
    for name in iface.split(","):
        ip = _host_ip(name.strip())
        if ip:
            local_sources.add(ip)

    if pcap_rotator is not None:
        pcap_rotator.start()

    sniffer.start(iface, bpf_filter)
    label = " », « ".join(n.strip() for n in iface.split(",") if n.strip())
    add_log(
        f"Capture démarrée sur « {label} »"
        + (f" (filtre BPF : {bpf_filter})" if bpf_filter else "")
        + (f" — {len(sniffer.ifaces)} interfaces simultanées"
           if len(sniffer.ifaces) > 1 else "")
    )
    if ban_engine.mode == "simulate":
        add_log(
            "Bannissement : mode simulation — les blocages sont audités, "
            "le pare-feu n'est jamais modifié."
        )
    elif ban_engine.mode == "active":
        logger.warning(
            "Bannissement ACTIF : les sources suspectes seront réellement "
            "bloquées dans le pare-feu (administrateur requis)."
        )


def stop_capture():
    """Demande l'arrêt de la capture (retour immédiat, pas de blocage)."""
    if not sniffer.wanted:
        return
    sniffer.stop()
    add_log("Capture arrêtée.")


# ---------------------------------------------------------------------------
# Interface : application des messages et rafraîchissement
# ---------------------------------------------------------------------------
def apply_capture_ui(active):
    """Passe l'interface en mode capture (True) ou arrêt (False)."""
    window["-startcap-"].update(
        button_color=("#ffffff", UI_BORDER if active else UI_ACCENT),
        disabled=active,
    )
    window["-stopcap-"].update(
        button_color=("#ffffff", "#a1260d" if active else UI_BORDER),
        disabled=not active,
    )
    window["-savepcap-"].update(
        button_color=(UI_TEXT, UI_PANEL2), disabled=active,
    )
    # La sélection multiple désactive la liste déroulante.
    window["-COMBO-"].update(disabled=active or _capture_all)
    window["-FILTERED-"].update(disabled=active)
    window["-apply-"].update(disabled=active)


def pump_ui():
    """Applique à l'interface les messages produits par la thread de capture."""
    global _logs_dirty, _alerts_dirty, _ml_dirty

    while True:
        try:
            kind, payload = ui_queue.get_nowait()
        except queue.Empty:
            return

        if kind == "log":
            log_list.append(payload)
            _logs_dirty = True
        elif kind == "alert":
            alert_list.append(payload)
            _alerts_dirty = True
        elif kind == "ml":
            ml_list.append(payload)
            _ml_dirty = True
        elif kind == "stopped":
            # La capture s'est arrêtée d'elle-même (erreur) : on resynchronise.
            sniffer.stop()
            apply_capture_ui(False)


def _show_top_attackers():
    """Popup : top des sources suspectes (score corrélé sur fenêtre longue)."""
    now = time.time()
    ranked = attacker_score.top(now)
    if not ranked:
        sg.popup(
            "Aucune alerte créditée pour l'instant.\n"
            f"Le score corréle les alertes sur {RULES.score_window:g} s.",
            title="Top des sources suspectes",
        )
        return
    lines = [
        f"{rank}. {ip}  —  score {score} "
        f"alerte(s) sur {RULES.score_window:g} s"
        for rank, (ip, score) in enumerate(ranked, start=1)
    ]
    sg.popup_scrolled(
        "\n".join(lines),
        title=f"Top des sources suspectes ({len(ranked)})",
        size=(60, min(len(ranked) + 2, 20)),
    )


def _current_rate() -> float:
    """Débit moyen en paquets/s sur les derniers échantillons (~10 s)."""
    if len(_rate_samples) < 2:
        return 0.0
    (t0, n0), (t1, n1) = _rate_samples[0], _rate_samples[-1]
    elapsed = t1 - t0
    if elapsed <= 0 or n1 < n0:
        # Compteur remis à zéro entre-temps (redémarrage de capture).
        return 0.0
    return (n1 - n0) / elapsed


def _session_alert_count() -> int:
    """Alertes de la session en cours (base SQLite si active, sinon liste)."""
    if store is not None:
        try:
            return store.count(_started_at)
        except Exception as exc:
            logger.warning("Lecture de l'historique impossible : %s", exc)
    return len(alert_list)


def _show_dashboard():
    """Popup : trafic/s, protocoles, sources, uptime, alertes."""
    top = []
    if store is not None:
        try:
            top = store.top_sources(_started_at, limit=5)
        except Exception as exc:
            logger.warning("Lecture de l'historique impossible : %s", exc)
    if not top:
        top = attacker_score.top(time.time(), limit=5)

    text = build_dashboard(
        packets_total=packets.total,
        kept=len(packets),
        max_packets=MAX_PACKETS,
        uptime_seconds=time.time() - _started_at,
        rate_per_s=_current_rate(),
        proto_counts=dict(proto_counts),
        top_sources=top,
        alert_count=_session_alert_count(),
        ml_alert_count=_ml_alert_count,
        ml_flows=ml.flows_count() if ml.enabled else 0,
        perf=metrics.snapshot(),
    )
    sg.popup_scrolled(text, title="Tableau de bord", size=(62, 22))


def _export_alerts(fmt):
    """Exporte l'historique des alertes en CSV ou JSON (choix du fichier)."""
    if store is None:
        sg.popup(
            "Persistance désactivée : rien à exporter.\n"
            "Activez [Storage] enabled = true dans okami.conf.",
            title="Exporter les alertes",
        )
        return
    default_path = str(
        config.pcap_dir
        / f"Okami-alertes_{datetime.now():%d-%m-%Y_%H-%M-%S}.{fmt}"
    )
    file_path = sg.popup_get_file(
        f"Exporter les alertes ({fmt.upper()})",
        save_as=True,
        no_window=True,
        default_path=default_path,
        default_extension=f".{fmt}",
    )
    if not file_path:
        return
    try:
        if fmt == "csv":
            target = store.export_csv(file_path)
        else:
            target = store.export_json(file_path)
        count = store.count()
        add_log(f"Export {fmt.upper()} : {target} ({count} alerte(s)).")
    except Exception as exc:
        sg.popup_error(f"Échec de l'export :\n{exc}", title="Ōkami")
        add_log(f"Échec de l'export : {exc}")


def _replay_worker(path, local_snapshot):
    """Thread du rejeu PCAP : rejoue hors interface, publie via ui_queue.

    Les alertes sont aussi auditées dans l'historique SQLite, comme celles
    de la capture en direct. Le thread de capture ne doit pas tourner en
    parallèle : l'état IA (flux) est partagé et non réentrant.

    Le cœur Rust est utilisé s'il est compilé et que l'IA n'est pas active
    (sinon, ou en cas d'échec du binaire, repli sur le moteur Python).
    """
    try:
        conf_path = config.CONFIG_FILE if config.CONFIG_FILE.exists() else None
        report, engine = replay_file(
            path, rules=RULES, local_srcs=local_snapshot,
            use_ml=ml.enabled, conf_path=conf_path,
        )
    except Exception as exc:
        ui_queue.put(
            ("log", f"Rejeu PCAP impossible ({path}) : {exc}")
        )
        return
    for alert in report.alerts:
        kind = "ml" if alert.kind == "ml" else "alert"
        ui_queue.put((kind, alert.message))
        _record_alert(alert.kind, alert.src_ip, alert.dst_ip, alert.message)
    top = (
        f" — top suspect : {report.top_sources[0][0]}"
        f" (score {report.top_sources[0][1]})"
        if report.top_sources else ""
    )
    moteur = "cœur Rust" if engine == "rust" else "Python"
    add_log(
        f"Rejeu PCAP terminé ({moteur}) : {path} — {report.packets} paquets, "
        f"{len(report.alerts)} alerte(s){top}."
    )


def _start_pcap_replay():
    """Menu Outils → Rejouer un PCAP : dialogue, garde-fous, thread dédié."""
    if sniffer.wanted:
        sg.popup(
            "Arrêtez la capture en cours avant de rejouer un PCAP :\n"
            "l'IA suit les flux dans un état partagé qui ne peut pas être "
            "alimenté par deux sources à la fois.",
            title="Rejouer un PCAP",
        )
        return
    file_path = sg.popup_get_file(
        "Rejouer un fichier PCAP",
        no_window=True,
        file_types=(("Fichiers PCAP", "*.pcap *.pcapng"),),
        default_extension=".pcap",
    )
    if not file_path:
        return
    add_log(f"Rejeu PCAP démarré : {file_path}…")
    threading.Thread(
        target=_replay_worker,
        args=(file_path, frozenset(local_sources)),
        daemon=True,
    ).start()


def _save_capture_dialog():
    """Enregistre les paquets en mémoire (format selon l'extension choisie).

    Partagé entre le bouton « Enregistrer la capture… » et le menu
    File → Save (ils faisaient la même chose... ou rien du tout).
    """
    to_save = [pkt for _, _, pkt in packets.snapshot()]
    if not to_save:
        sg.popup("Sauvegarde impossible,\naucun paquet disponible", title="OK")
        return
    default_path = str(
        config.pcap_dir
        / f"Okami-capture_{datetime.now():%d-%m-%Y_%H-%M-%S}.pcapng"
    )
    file_path = sg.popup_get_file(
        "Save as (extension .pcapng ou .pcap)",
        save_as=True,
        no_window=True,
        default_path=default_path,
        default_extension=".pcapng",
        file_types=(
            ("PCAPNG (recommandé)", "*.pcapng"),
            ("PCAP classique", "*.pcap"),
        ),
    )
    if not file_path:
        return
    try:
        fmt = write_capture(to_save, file_path)
        add_log(
            f"Capture sauvegardée ({fmt.upper()}) : "
            f"{file_path} ({len(to_save)} paquets)"
        )
        if len(to_save) < packets.total:
            add_log(
                f"Attention : {packets.total - len(to_save)} paquets "
                "antérieurs à la limite mémoire non inclus."
            )
    except Exception as exc:
        sg.popup_error(f"Échec de la sauvegarde :\n{exc}", title="Ōkami")
        add_log(f"Échec de sauvegarde : {exc}")


def _show_properties():
    """Menu File → Properties : état courant et chemins, en lecture seule."""
    ban_mode_label = {
        "off": "désactivé",
        "simulate": "simulation (audit, aucun blocage réel)",
        "active": "ACTIF (blocage réel dans le pare-feu)",
    }.get(ban_engine.mode, ban_engine.mode)
    lines = [
        "Ōkami — propriétés de la session",
        "",
        f"Configuration      : {config.CONFIG_FILE}",
        "Interface          : "
        + ("toutes les interfaces" if _capture_all else capiface),
        f"Filtre BPF         : {window['-FILTERED-'].get() or '(aucun)'}",
        "Capture            : "
        + ("en cours" if sniffer.wanted else "arrêtée"),
        f"Paquets            : {packets.total} capturés, "
        f"{len(packets)} conservés (limite {MAX_PACKETS})",
        f"Alertes (session)  : {_session_alert_count()}",
        "",
        "IA XGBoost         : "
        + (
            f"active, seuil {config.ml_threshold:.2f}, inférence tous les "
            f"{config.ml_check_packets} paquets, "
            f"{'alertes Discord' if config.ml_alert else 'mode observation'}"
            if ml.enabled
            else f"indisponible ({ml.unavailable_reason or 'désactivée'})"
        ),
        f"Bannissement [Ban] : {ban_mode_label}",
        "Liste blanche      : "
        + (", ".join(config.ban_whitelist) or "(vide)"),
        "",
        f"Journal            : {config.log_dir}",
        f"Dossier PCAP       : {config.pcap_dir}",
        "Base d'alertes     : "
        + (f"{store.db_path} (rétention "
           f"{config.storage_retention_days} j)" if store is not None
           else "désactivée"),
        "Rapport quotidien  : "
        + (f"{config.report_hour} h" if config.report_hour >= 0
           else "désactivé"),
        "Rotation PCAP      : "
        + (f"active ({config.pcap_rotate_max_mb} Mo/fichier)"
           if config.pcap_rotate_enabled else "désactivée"),
        "Webhook            : "
        + ("configuré" if config.webhook_url else "non configuré")
        + f" (via {config.webhook_source})",
        f"Administrateur     : {config.admin_name or '-'}",
    ]
    sg.popup_scrolled("\n".join(lines), title="Propriétés", size=(84, 26))


def _report_text(day):
    """Rapport quotidien à partir de la base (ou des données de session)."""
    if store is not None:
        return build_daily_report(
            day,
            alert_count=store.count_day(day),
            top_sources=store.top_sources_day(day),
            top_kinds=store.top_kinds_day(day),
            proto_counts=dict(proto_counts),
            captured=packets.total,
        )
    return build_daily_report(
        day,
        alert_count=len(alert_list),
        top_sources=attacker_score.top(time.time()),
        top_kinds=[("scan", len(alert_list))],
        proto_counts=dict(proto_counts),
        captured=packets.total,
    )


def _send_daily_report(day, manual=False):
    """Construit le rapport du jour et le met en file vers Discord."""
    text = _report_text(day)
    alerts.send_report(text)
    notify.notify(text)  # Telegram / Slack / e-mail (si configurés)
    if manual:
        sg.popup_scrolled(text, title=f"Rapport du {day:%d/%m/%Y}",
                          size=(62, 22))
    add_log(
        f"Rapport quotidien du {day:%d/%m/%Y} "
        + ("affiché (Discord désactivé)." if not config.webhook_url
           else "envoyé sur Discord.")
    )
    logger.info("Rapport du %s :\n%s", day, text)


def _maybe_daily_report():
    """Envoie le rapport une fois par jour à l'heure configurée."""
    global _last_report_day
    if config.report_hour < 0:
        return
    now = datetime.now()
    if now.hour < config.report_hour or _last_report_day == now.date():
        return
    _last_report_day = now.date()
    _send_daily_report(now.date())


def _watchdog_tick():
    """Contrôle périodique des threads de capture (arrêt involontaire)."""
    global _last_watchdog
    if not sniffer.wanted:
        return
    now = time.time()
    if now - _last_watchdog < config.perf_watchdog_interval:
        return
    _last_watchdog = now
    restarted = sniffer.check()
    if restarted:
        add_log(
            "Watchdog : thread de capture relancée sur "
            + ", ".join(restarted) + "."
        )
    elif sniffer.failed:
        add_log(
            "Watchdog : interface(s) en échec : "
            + ", ".join(sniffer.failed)
            + " (redémarrage manuel nécessaire)."
        )


def _iface_label():
    """Nom d'interface affiché (« Toutes (3) » pour une capture multiple)."""
    value = active_iface or capiface
    names = [n.strip() for n in value.split(",") if n.strip()]
    if len(names) > 1:
        return f"Toutes ({len(names)})"
    return names[0] if names else value


def _status_text():
    kept = len(packets)
    state = "● Capture en cours" if sniffer.wanted else "○ En attente"
    text = (
        f"{state}  |  Interface : {_iface_label()}  |  "
        f"Paquets : {packets.total} capturés / {kept} conservés "
        f"(limite {MAX_PACKETS})"
    )
    if kept >= MAX_PACKETS:
        text += "  |  ⚠ mémoire saturée : les plus anciens paquets sont écartés"
    if ml.enabled:
        text += (
            f"  |  IA : {ml.flows_count()} flux suivis"
            f" · {_ml_alert_count} détection(s)"
        )
    # Performance : temps de traitement, débit, mémoire du processus.
    snap = metrics.snapshot()
    text += (
        f"  |  {snap['avg_us']:.0f} µs/paquet"
        f" · {snap['rate']:.0f} p/s"
        f" · {snap['memory_mb']:.0f} Mo"
    )
    if snap["sampled_out"]:
        text += f" · échantillonné {snap['sampled_out']:.0f}"
    if sniffer.failed:
        text += f"  |  ⚠ iface en échec : {', '.join(sniffer.failed)}"
    top = attacker_score.top(time.time(), limit=1)
    if top:
        text += f"  |  ⚠ Top suspect : {top[0][0]} (score {top[0][1]})"
    return text


_seen_version = -1
_rendered_version = -1
_last_table_render = 0.0


def _render_packet_table(version):
    """Réalimente la table des paquets (opération Tk en O(nb lignes)).

    Appelée au plus une fois par seconde depuis ``refresh_display`` : à fort
    débit, un Treeview reconstruit 4 fois par seconde coûtait à lui seul plus
    de la moitié d'un cœur, sans intérêt — un humain ne lit pas 2 000 lignes
    qui défilent à cette vitesse. ``rendered_packets`` garde l'image exacte
    des lignes affichées pour que le clic « détail » reste cohérent.
    """
    global rendered_packets, _rendered_version
    rendered_packets = visible_packets
    _rendered_version = version
    window["-pktsall-"].update(
        values=[[line] for _, line, _ in rendered_packets]
    )
    _scroll_packets_to_end()


def _scroll_packets_to_end():
    """Défile jusqu'à la dernière ligne (le widget virtuel n'a pas de
    ``scroll_to_index`` : on demande à Tk de rendre la dernière ligne)."""
    try:
        items = window["-pktsall-"].Widget.get_children()
        if items:
            window["-pktsall-"].Widget.see(items[-1])
    except Exception:  # fenêtre en cours de fermeture, widget absent…
        pass


def refresh_display():
    """Met à jour les listes et la barre d'état (uniquement si nécessaire)."""
    global _logs_dirty, _alerts_dirty, _ml_dirty, visible_packets, _seen_version
    global _rendered_version, _last_table_render

    # Débit : un échantillon (temps, total) par rafraîchissement, purgé au
    #-delà de la fenêtre — sert au tableau de bord (paquets/s).
    _rate_samples.append((time.time(), packets.total))
    while len(_rate_samples) > 1 and (
        _rate_samples[-1][0] - _rate_samples[0][0] > 10.0
    ):
        _rate_samples.popleft()

    # Paquets : instantané à chaque arrivée, mais rendu de la table limité à
    # TABLE_REFRESH_S (reconstruire 2 000 lignes à 4 Hz coûtait ~10 % d'un
    # cœur en continu). Si le flux s'arrête juste après un rendu sauté, le
    # dernier état est rattrapé au rafraîchissement suivant.
    now = time.time()
    changed = packets.version != _seen_version
    if changed:
        _seen_version = packets.version
        visible_packets = packets.snapshot(MAX_VISIBLE)
        if now - _last_table_render >= TABLE_REFRESH_S or not sniffer.wanted:
            _last_table_render = now
            _render_packet_table(_seen_version)
    elif _rendered_version != _seen_version:
        _last_table_render = now
        _render_packet_table(_seen_version)

    if _alerts_dirty:
        _alerts_dirty = False
        window["-alerts-"].update(
            values=list(alert_list), scroll_to_index=len(alert_list) - 1
        )

    if _logs_dirty:
        _logs_dirty = False
        window["-logs-"].update(
            values=list(log_list), scroll_to_index=len(log_list) - 1
        )

    if _ml_dirty:
        _ml_dirty = False
        window["-ml-"].update(
            values=list(ml_list), scroll_to_index=len(ml_list) - 1
        )

    window["-STATUS-"].update(_status_text())


# ---------------------------------------------------------------------------
# Graphique temps réel
# ---------------------------------------------------------------------------
def update_graph(i):
    """Recalcul du diagramme en barres (lecture O(1) des compteurs)."""
    plt.cla()
    plt.bar(proto_counts.keys(), proto_counts.values(),
            color=["#569cd6", "#4ec9b0", "#f48771", "#d7ba7d"])
    for spine in ax.spines.values():
        spine.set_color(UI_BORDER)
    plt.title("Distribution des paquets par protocole", color=UI_TEXT)
    plt.xlabel("Protocole", color=UI_TEXT)
    plt.ylabel("Nombre de paquets", color=UI_TEXT)


fig, ax = plt.subplots()
fig.patch.set_facecolor(UI_PANEL)
ax.set_facecolor(UI_BG)
ax.tick_params(axis="x", colors=UI_TEXT)
ax.tick_params(axis="y", colors=UI_TEXT)
ani = animation.FuncAnimation(
    fig, update_graph, interval=1000, cache_frame_data=False
)


def draw_figure(canvas, figure):
    figure_canvas_agg = FigureCanvasTkAgg(figure, canvas)
    figure_canvas_agg.draw()
    figure_canvas_agg.get_tk_widget().pack(side="top", fill="both", expand=1)
    return figure_canvas_agg


draw_figure(window["-CANVAS-"].TKCanvas, fig)


# ---------------------------------------------------------------------------
# Boucle principale : une seule boucle, aucun blocage imbriqué
# ---------------------------------------------------------------------------
def _normalize_menu_event(event):
    """Extrait la clé d'un événement de menu ``"Texte::clé"``.

    FreeSimpleGUI (5.3) renvoie l'événement complet du menu
    (``"Rejouer un PCAP...::replay_pcap"``) et non la seule clé :
    sans cette normalisation, aucun handler ``::clé`` ne matche et le
    clic semble ne rien faire. Les autres événements sont inchangés.
    """
    if isinstance(event, str) and "::" in event:
        return event.rsplit("::", 1)[-1]
    return event


def main():
    """Boucle d'événements de l'application."""
    global capiface, _capture_all

    while True:
        event, values = window.read(timeout=UI_REFRESH_MS)
        event = _normalize_menu_event(event)

        if event in (sg.WIN_CLOSED, "Exit"):
            break

        if event == "-COMBO-":
            capiface = values["-COMBO-"]

        elif event == "-allif-":
            _capture_all = bool(values["-allif-"])
            if not sniffer.wanted:
                window["-COMBO-"].update(disabled=_capture_all)

        elif event == "-apply-":
            bpf = values["-FILTERED-"]
            add_log(
                "Filtre BPF enregistré"
                + (f" : {bpf}" if bpf else " (aucun)")
                + (" — appliqué au prochain démarrage." if sniffer.wanted else ".")
            )

        elif event == "-startcap-":
            apply_capture_ui(True)
            target = ",".join(ifaces) if _capture_all else capiface
            start_capture(target, values["-FILTERED-"])

        elif event == "-stopcap-":
            apply_capture_ui(False)
            stop_capture()

        elif event == "-savepcap-":
            _save_capture_dialog()

        elif event == "-pktsall-" and values["-pktsall-"]:
            # La Table renvoie des INDEX de lignes (widget virtuel) :
            # ils correspondent 1:1 à rendered_packets — l'image affichée,
            # qui peut être en retard d'au plus TABLE_REFRESH_S sur l'instant
            # courant (le rendu est limité à 1 Hz).
            index = values["-pktsall-"][0]
            packet = (
                rendered_packets[index][2]
                if 0 <= index < len(rendered_packets) else None
            )
            if packet is None:
                add_log("Paquet expiré (liste rafraîchie) : détail indisponible.")
            else:
                sg.popup_scrolled(
                    packet.show(dump=True), title="Packet Details", size=(80, 20)
                )

        elif event == "topatk":
            _show_top_attackers()

        elif event == "Open":
            _start_pcap_replay()

        elif event == "savekey":
            _save_capture_dialog()

        elif event == "Properties":
            _show_properties()

        elif event == "replay_pcap":
            _start_pcap_replay()

        elif event == "dash":
            _show_dashboard()

        elif event in ("exp_csv", "exp_json"):
            _export_alerts("csv" if event == "exp_csv" else "json")

        elif event == "report_now":
            _send_daily_report(datetime.now().date(), manual=True)

        elif event == "À propos de Okami":
            sg.popup(
                "Ōkami — IDS assisté par intelligence artificielle\n\n"
                f"Configuration : {config.CONFIG_FILE}\n"
                f"Journal       : {config.log_dir}\n"
                f"Sauvegardes   : {config.pcap_dir}\n"
                f"Administrateur: {config.admin_name or '-'}",
                title="À propos de Ōkami",
            )

        # Chaque itération : on applique les messages reçus puis on rafraîchit.
        pump_ui()
        refresh_display()
        _maybe_daily_report()
        _watchdog_tick()

    stop_capture()
    try:
        ani.event_source.stop()
    except Exception:
        pass
    window.close()
    if pcap_rotator is not None:
        pcap_rotator.stop()
    if store is not None:
        store.close()


if __name__ == "__main__":
    main()
