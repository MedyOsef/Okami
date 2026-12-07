#!env/bin/python
"""
Ōkami — Intrusion Detection System assisté par intelligence artificielle.

Capture de paquets (Scapy), détection de scans (SYN / FIN / NULL / XMAS),
visualisation en temps réel (Matplotlib) et alertes Discord.

Règle d'or de ce module : la thread de capture ne touche jamais directement
à l'interface Tk (non thread-safe). Elle dépose ses messages dans
``ui_queue`` ; seule la boucle d'événements principale les applique via
``pump_ui()`` / ``refresh_display()``.
"""
import platform
import queue
import socket
import threading
import time
from collections import defaultdict, deque
from datetime import datetime

import matplotlib.animation as animation
import matplotlib.pyplot as plt
import psutil
import scapy.all as scp
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from PIL import Image
# FreeSimpleGUI est le fork gratuit (LGPL) de PySimpleGUI. La version
# PySimpleGUI 5 installée ici refuse de démarrer : licence expirée.
import FreeSimpleGUI as sg
from scapy.arch import get_if_list

import alert_messages_sender
import config
import ml

logger = config.setup_logging()

# ---------------------------------------------------------------------------
# Limites : l'application doit rester stable sur des captures longues.
# ---------------------------------------------------------------------------
MAX_PACKETS = 20_000   # paquets conservés en mémoire (export .pcap)
MAX_VISIBLE = 500      # lignes affichées dans la liste « ALL PACKETS »
MAX_ALERTS = 500       # alertes affichées
MAX_LOGS = 500         # entrées affichées dans la zone de logs
MAX_ML = 500           # détections IA affichées dans le panneau dédié
UI_REFRESH_MS = 250    # cadence de rafraîchissement de l'interface
SNIFF_TIMEOUT = 1      # s : permet d'arrêter la capture sans attendre un paquet
MAX_SNIFF_ERRORS = 5   # erreurs consécutives avant abandon

# ---------------------------------------------------------------------------
# État partagé
# ---------------------------------------------------------------------------
# Écrit par la thread de capture, lu par l'interface (protégé par verrou).
packets = deque(maxlen=MAX_PACKETS)          # (uid, ligne affichée, paquet)
packets_lock = threading.Lock()
packets_version = 0                          # incrémenté à chaque paquet
packets_total = 0                            # total de la session en cours
visible_packets = []                         # copie affichée dans la listbox

# Écrit et lu PAR L'INTERFACE UNIQUEMENT (aucun verrou nécessaire).
log_list = deque(maxlen=MAX_LOGS)
alert_list = deque(maxlen=MAX_ALERTS)
ml_list = deque(maxlen=MAX_ML)      # détections IA (panneau « MENACES IA »)
_logs_dirty = False
_alerts_dirty = False
_ml_dirty = False

# Messages produits par la thread de capture -> appliqués par l'interface.
ui_queue: "queue.Queue[tuple]" = queue.Queue()

# Compteurs de protocoles : mis à jour à l'arrivée, lus par le graphe (O(1)).
proto_counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0}

# Capture
capture_thread = None
capture_wanted = False
active_iface = None
active_filter = ""

# Détection de scans
alerted_ips = {}
scan_attempts = defaultdict(list)

# Détection IA : alertes émises par flux (une par flux, puis cooldown).
_ml_alerted = {}
_ml_alert_count = 0
SYN_THRESHOLD = 20
FIN_THRESHOLD = 5
NULL_THRESHOLD = 5
XMAS_THRESHOLD = 5
TIME_WINDOW = 20          # fenêtre de détection, en secondes
PURGE_EVERY = 1_000       # paquets entre deux purges des tables de détection
_purge_counter = 0
_packet_uid = 0
_pkt_limit_warned = False

# Cache de l'adresse IP locale : on n'interroge psutil qu'une fois par iface.
_host_ip_cache = {}


# ---------------------------------------------------------------------------
# Utilitaires
# ---------------------------------------------------------------------------
def resize_image(image_path, new_width, new_height):
    """Redimensionne le logo et renvoie le chemin du fichier produit."""
    image = Image.open(image_path)
    image = image.resize((new_width, new_height))
    image.save(str(config.BASE_DIR / "resized_image.png"))
    return str(config.BASE_DIR / "resized_image.png")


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
# depuis lequel elle est lancée).
logo_source = config.BASE_DIR / "assets" / "logo-7.png"
if logo_source.exists():
    logo_file = resize_image(logo_source, 110, 110)
else:
    logo_file = ""

sg.theme("DarkGrey15")

menu_def = [
    ["&File", ["&Open", "&Save::savekey", "---", "&Properties", "E&xit"]],
    ["&Help", ["&À propos de Okami"]],
]

logo_element = (
    sg.Image(filename=logo_file, pad=((70, 0), 0))
    if logo_file
    else sg.Text("", pad=((70, 0), 0))
)

layout = [
    [sg.Menu(menu_def)],
    [
        sg.Text("Interface:", font=("Helvetica Bold", 10)),
        sg.Combo(
            values=ifaces,
            readonly=True,
            key="-COMBO-",
            enable_events=True,
            default_value=capiface,
            text_color="#f3f3f3",
        ),
        sg.Text("BPF Filters:", pad=((20, 0), 0)),
        sg.Input(
            key="-FILTERED-",
            size=(70, 10),
            font=("Helvetica", 13),
            default_text="",
            text_color="#f3f3f3",
        ),
        sg.Button(
            "Apply",
            key="-apply-",
            button_color=("#f3f3f3", "#0a85d9"),
            size=(10, None),
            font=("Helvetica Bold", 11),
        ),
        logo_element,
    ],
    [
        sg.Button("Start Capture", key="-startcap-", button_color=("#f3f3f3", "#0a85d9")),
        sg.Button("Stop Capture", key="-stopcap-", disabled=True),
        sg.Button("Save Capture", key="-savepcap-", disabled=True),
    ],
    [
        sg.Text("ALL PACKETS", font=("Helvetica Bold", 14), size=(52, None), justification="left"),
        sg.Text(
            "ALERT PACKETS",
            font=("Helvetica Bold", 14),
            pad=((237, 0), 0),
            size=(70, None),
            justification="left",
        ),
    ],
    [
        sg.Listbox(
            key="-pktsall-",
            size=(88, 20),
            font=("Helvetica", 12),
            values=[],
            enable_events=True,
            text_color="#0a85d9",
        ),
        sg.Listbox(
            key="-alerts-",
            size=(80, 20),
            font=("Helvetica", 12),
            values=[],
            enable_events=True,
            text_color="red",
        ),
    ],
    [
        sg.Canvas(key="-CANVAS-"),
        sg.Column(
            [
                [sg.Text("LOGS", font=("Helvetica Bold", 14))],
                [
                    sg.Listbox(
                        key="-logs-",
                        size=(66, 29),
                        font=("Helvetica", 9),
                        values=[],
                        enable_events=True,
                        text_color="white",
                    )
                ],
            ]
        ),
        sg.Column(
            [
                [
                    sg.Text(
                        "MENACES IA (XGBoost)",
                        font=("Helvetica Bold", 14),
                        text_color="#ff9900",
                    )
                ],
                [
                    sg.Listbox(
                        key="-ml-",
                        size=(46, 29),
                        font=("Helvetica", 9),
                        values=[],
                        enable_events=True,
                        text_color="#ff9900",
                    )
                ],
            ],
            pad=((10, 0), (0, 0)),
        ),
    ],
    [
        sg.Text(
            "Prêt.",
            key="-STATUS-",
            font=("Helvetica", 10),
            text_color="#f3f3f3",
            expand_x=True,
        )
    ],
]

window = sg.Window(
    "Ōkami",
    layout,
    icon=str(config.BASE_DIR / "assets" / "logo.ico"),
    finalize=True,
    location=(0, 0),
)
window.TKroot.geometry("1480x950")

add_log(f"Okami démarré — journal : {config.log_dir}")
if config.webhook_url:
    add_log(f"Alertes Discord activées (webhook via {config.webhook_source}).")
else:
    add_log(
        "Aucun webhook configuré (OKAMI_WEBHOOK_URL ou okami.conf) : "
        "alertes locales uniquement."
    )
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
    if pkt.haslayer(scp.TCP):
        proto_counts["TCP"] += 1
    elif pkt.haslayer(scp.UDP):
        proto_counts["UDP"] += 1
    elif pkt.haslayer(scp.ICMP):
        proto_counts["ICMP"] += 1
    else:
        proto_counts["Other"] += 1


def pkt_process(pkt):
    """Callback Scapy : range le paquet et lance les détections."""
    global _packet_uid, packets_version, packets_total, _pkt_limit_warned

    _packet_uid += 1
    summary = pkt.summary()
    line = f"[{_packet_uid:06d}] {summary} - {datetime.now():%d/%m/%Y %H:%M:%S}"

    with packets_lock:
        if len(packets) == MAX_PACKETS and not _pkt_limit_warned:
            _pkt_limit_warned = True
            # Déclaré ici puis affiché par l'interface (voir pump_ui).
            ui_queue.put(
                ("log", f"{datetime.now():%Y-%m-%d %H:%M:%S} - "
                        f"Limite de {MAX_PACKETS} paquets atteinte : "
                        "les plus anciens sont écartés (l'export .pcap sera tronqué).")
            )
        packets.append((_packet_uid, line, pkt))
        packets_version += 1
    packets_total += 1

    _count_protocol(pkt)
    detect_scans(pkt)

    # Intelligence artificielle : suivi du flux puis inférence périodique
    # (une fois tous les ml_check_packets paquets, jamais par paquet).
    if ml.enabled:
        ml.observe(pkt)
        if ml.due():
            for detection in ml.infer():
                _handle_ml_detection(detection)


# ---------------------------------------------------------------------------
# Détection de scans
# ---------------------------------------------------------------------------
def display_alert(message, src_ip, dst_ip):
    """Ajoute l'alerte à l'interface et la transmet à Discord (sans bloquer)."""
    now = time.time()
    if src_ip == _host_ip(active_iface):
        return  # nos propres paquets ne sont pas une intrusion

    last = alerted_ips.get(src_ip)
    if last is not None and now - last < TIME_WINDOW:
        return  # déjà signalée il y a moins de TIME_WINDOW secondes

    alerted_ips[src_ip] = now
    ui_queue.put(("alert", message))
    add_log(message)
    alert_messages_sender.send_message(src_ip, dst_ip)


def _purge_detection_tables(now):
    """Oublie les IPs et les tentatives trop vieilles (mémoire bornée)."""
    for ip in [ip for ip, ts in alerted_ips.items() if now - ts > TIME_WINDOW]:
        del alerted_ips[ip]
    for key in [k for k, ts in _ml_alerted.items() if now - ts > TIME_WINDOW]:
        del _ml_alerted[key]
    for ip in [
        ip
        for ip, attempts in scan_attempts.items()
        if not attempts or now - attempts[-1][1] > TIME_WINDOW
    ]:
        del scan_attempts[ip]


def _handle_ml_detection(detection):
    """Affiche et journalise une détections IA (Discord si ml_alert=true).

    Appelé depuis la thread de capture : tout passe par ``ui_queue``.
    """
    global _ml_alert_count

    src_ip, dst_ip = detection["src"], detection["dst"]
    if src_ip == _host_ip(active_iface):
        return  # notre propre trafic n'est pas une menace

    now = time.time()
    key = (src_ip, dst_ip, detection["dport"])
    last = _ml_alerted.get(key)
    if last is not None and now - last < TIME_WINDOW:
        return  # flux déjà signalé récemment
    _ml_alerted[key] = now
    _ml_alert_count += 1

    message = (
        f"[IA] {detection['label']} ({detection['proba']:.0%}) — "
        f"{src_ip} → {dst_ip}:{detection['dport']} "
        f"({detection['service']}, {detection['pkts']} paquets)"
    )
    ui_queue.put(("ml", message))
    add_log(message)
    if config.ml_alert:
        alert_messages_sender.send_message(
            src_ip, dst_ip, kind="ml", details=detection
        )
    else:
        logger.info(
            "Mode observation IA : détection non envoyée sur Discord."
        )


def detect_scans(pkt):
    """Détecte les scans SYN, FIN, NULL et XMAS (fenêtre glissante)."""
    global _purge_counter

    if not pkt.haslayer(scp.IP):
        return

    src_ip = pkt[scp.IP].src
    dst_ip = pkt[scp.IP].dst
    current_time = time.time()

    if pkt.haslayer(scp.TCP):
        flags = pkt[scp.TCP].flags

        # DÉTECTION SYN
        if flags == "S":
            scan_attempts[src_ip].append(("SYN", current_time))
            attempts = [
                t for t in scan_attempts[src_ip]
                if t[0] == "SYN" and current_time - t[1] <= TIME_WINDOW
            ]
            if len(attempts) >= SYN_THRESHOLD:
                display_alert(
                    f"[ALERTE] Scan SYN détecté de {src_ip} et signalé "
                    + datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
                    src_ip,
                    dst_ip,
                )

        # DÉTECTION FIN
        elif flags == "F":
            scan_attempts[src_ip].append(("FIN", current_time))
            attempts = [
                t for t in scan_attempts[src_ip]
                if t[0] == "FIN" and current_time - t[1] <= TIME_WINDOW
            ]
            if len(attempts) >= FIN_THRESHOLD:
                display_alert(
                    f"[ALERTE] Scan FIN détecté de {src_ip} avec {len(attempts)} tentatives FIN.",
                    src_ip,
                    dst_ip,
                )

        # DÉTECTION NULL
        elif flags == 0:
            scan_attempts[src_ip].append(("NULL", current_time))
            attempts = [
                t for t in scan_attempts[src_ip]
                if t[0] == "NULL" and current_time - t[1] <= TIME_WINDOW
            ]
            if len(attempts) >= NULL_THRESHOLD:
                display_alert(
                    f"[ALERTE] Scan NULL détecté de {src_ip} avec {len(attempts)} tentatives NULL.",
                    src_ip,
                    dst_ip,
                )

        # DÉTECTION XMAS (FIN + PSH + URG)
        elif flags == 0x29:
            scan_attempts[src_ip].append(("XMAS", current_time))
            attempts = [
                t for t in scan_attempts[src_ip]
                if t[0] == "XMAS" and current_time - t[1] <= TIME_WINDOW
            ]
            if len(attempts) >= XMAS_THRESHOLD:
                display_alert(
                    f"[ALERTE] Scan XMAS détecté de {src_ip} avec {len(attempts)} tentatives XMAS.",
                    src_ip,
                    dst_ip,
                )

        # Nettoyage des tentatives hors fenêtre pour cette IP
        scan_attempts[src_ip] = [
            attempt for attempt in scan_attempts[src_ip]
            if current_time - attempt[1] <= TIME_WINDOW
        ]

    _purge_counter += 1
    if _purge_counter >= PURGE_EVERY:
        _purge_counter = 0
        _purge_detection_tables(current_time)


# ---------------------------------------------------------------------------
# Capture de paquets (thread unique, créée à la première demande)
# ---------------------------------------------------------------------------
def _capture_loop():
    """
    Tant qu'une capture est demandée, capture par tranches d'une seconde.

    Le ``timeout`` de sniff garantit que l'arrêt est pris en compte en moins
    d'une seconde, même sur une interface silencieuse — et évite d'avoir
    deux threads de capture si l'utilisateur relance vite.
    """
    global capture_wanted
    errors = 0

    while True:
        if not capture_wanted:
            time.sleep(0.2)
            continue

        iface, bpf = active_iface, active_filter
        try:
            scp.sniff(
                prn=pkt_process,
                iface=iface,
                filter=bpf,
                store=0,
                timeout=SNIFF_TIMEOUT,
            )
            errors = 0
        except Exception as exc:
            errors += 1
            reason = str(exc).lower()
            hint = ""
            if "adapter" in reason or "permission" in reason or "denied" in reason:
                hint = (
                    " → relancez Ōkami en administrateur "
                    "(Npcap/libpcap l'exige) et vérifiez son installation."
                )
            add_log(f"Erreur de capture sur « {iface} » : {exc}{hint}")
            if errors >= MAX_SNIFF_ERRORS:
                capture_wanted = False
                add_log("Capture interrompue : trop d'erreurs consécutives.")
                ui_queue.put(("stopped", None))
                errors = 0
                continue
            time.sleep(1)


def _ensure_sniffer():
    """Crée la thread de capture si elle n'existe pas encore."""
    global capture_thread
    if capture_thread is None or not capture_thread.is_alive():
        capture_thread = threading.Thread(
            target=_capture_loop, name="okami-sniffer", daemon=True
        )
        capture_thread.start()


def start_capture(iface, bpf_filter):
    """Remet l'état à zéro et démarre la capture sur l'interface donnée."""
    global capture_wanted, active_iface, active_filter
    global packets_version, packets_total, _pkt_limit_warned, _purge_counter
    global _ml_alert_count

    with packets_lock:
        packets.clear()
        packets_version += 1  # force le rafraîchissement de la listbox
    alert_list.clear()
    log_list.clear()
    ml_list.clear()
    proto_counts.update({"TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0})
    scan_attempts.clear()
    alerted_ips.clear()
    _ml_alerted.clear()
    _ml_alert_count = 0
    ml.reset()

    packets_total = 0
    _pkt_limit_warned = False
    _purge_counter = 0
    active_iface = iface
    active_filter = bpf_filter
    capture_wanted = True

    _ensure_sniffer()
    add_log(
        f"Capture démarrée sur « {iface} »"
        + (f" (filtre BPF : {bpf_filter})" if bpf_filter else "")
    )


def stop_capture():
    """Demande l'arrêt de la capture (retour immédiat, pas de blocage)."""
    global capture_wanted
    if not capture_wanted:
        return
    capture_wanted = False
    add_log("Capture arrêtée.")


# ---------------------------------------------------------------------------
# Interface : application des messages et rafraîchissement
# ---------------------------------------------------------------------------
def apply_capture_ui(active):
    """Passe l'interface en mode capture (True) ou arrêt (False)."""
    window["-startcap-"].update(
        button_color=("#f3f3f3", "#606060" if active else "#2e4499"),
        disabled=active,
    )
    window["-stopcap-"].update(
        button_color=("#f3f3f3", "#d60000" if active else "#606060"),
        disabled=not active,
    )
    window["-savepcap-"].update(disabled=active)
    window["-COMBO-"].update(disabled=active)
    window["-FILTERED-"].update(disabled=active)
    window["-apply-"].update(disabled=active)


def pump_ui():
    """Applique à l'interface les messages produits par la thread de capture."""
    global _logs_dirty, _alerts_dirty, _ml_dirty, capture_wanted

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
            capture_wanted = False
            apply_capture_ui(False)


def _status_text():
    with packets_lock:
        kept = len(packets)
    state = "● Capture en cours" if capture_wanted else "○ En attente"
    text = (
        f"{state}  |  Interface : {active_iface or capiface}  |  "
        f"Paquets : {packets_total} capturés / {kept} conservés "
        f"(limite {MAX_PACKETS})"
    )
    if kept >= MAX_PACKETS:
        text += "  |  ⚠ mémoire saturée : les plus anciens paquets sont écartés"
    if ml.enabled:
        text += (
            f"  |  IA : {ml.flows_count()} flux suivis"
            f" · {_ml_alert_count} détection(s)"
        )
    return text


def refresh_display():
    """Met à jour les listes et la barre d'état (uniquement si nécessaire)."""
    global _logs_dirty, _alerts_dirty, _ml_dirty, visible_packets, _seen_version

    # Paquets : reconstruit la liste seulement quand un paquet est arrivé.
    with packets_lock:
        changed = packets_version != _seen_version
        if changed:
            _seen_version = packets_version
            visible_packets = list(packets)[-MAX_VISIBLE:]

    if changed:
        window["-pktsall-"].update(
            values=[line for _, line, _ in visible_packets],
            scroll_to_index=len(visible_packets) - 1,
        )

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


_seen_version = -1


# ---------------------------------------------------------------------------
# Graphique temps réel
# ---------------------------------------------------------------------------
def update_graph(i):
    """Recalcul du diagramme en barres (lecture O(1) des compteurs)."""
    plt.cla()
    plt.bar(proto_counts.keys(), proto_counts.values(),
            color=["blue", "green", "red", "purple"])
    plt.title("Packet Distribution by Protocol", color="white")
    plt.xlabel("Protocol", color="white")
    plt.ylabel("Number of Packets", color="white")


fig, ax = plt.subplots()
fig.patch.set_facecolor("#282828")
ax.set_facecolor("#1e1e1e")
ax.tick_params(axis="x", colors="white")
ax.tick_params(axis="y", colors="white")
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
def run():
    """Boucle d'événements de l'application (exécutée uniquement en direct)."""
    global capiface

    while True:
        event, values = window.read(timeout=UI_REFRESH_MS)

        if event in (sg.WIN_CLOSED, "Exit"):
            break

        if event == "-COMBO-":
            capiface = values["-COMBO-"]

        elif event == "-apply-":
            bpf = values["-FILTERED-"]
            add_log(
                "Filtre BPF enregistré"
                + (f" : {bpf}" if bpf else " (aucun)")
                + (" — appliqué au prochain démarrage." if capture_wanted else ".")
            )

        elif event == "-startcap-":
            apply_capture_ui(True)
            start_capture(capiface, values["-FILTERED-"])

        elif event == "-stopcap-":
            apply_capture_ui(False)
            stop_capture()

        elif event == "-savepcap-":
            with packets_lock:
                to_save = [pkt for _, _, pkt in packets]
            if not to_save:
                sg.popup("Sauvegarde impossible,\naucun paquet disponible", title="OK")
            else:
                default_path = str(
                    config.pcap_dir
                    / f"Okami-capture_{datetime.now():%d-%m-%Y_%H-%M-%S}.pcap"
                )
                file_path = sg.popup_get_file(
                    "Save as",
                    save_as=True,
                    no_window=True,
                    default_path=default_path,
                    default_extension=".pcap",
                )
                if file_path:
                    try:
                        scp.wrpcap(file_path, to_save)
                        add_log(
                            f"Capture sauvegardée : {file_path} ({len(to_save)} paquets)"
                        )
                        if len(to_save) < packets_total:
                            add_log(
                                f"Attention : {packets_total - len(to_save)} paquets "
                                "antérieurs à la limite mémoire non inclus."
                            )
                    except Exception as exc:
                        sg.popup_error(
                            f"Échec de la sauvegarde :\n{exc}", title="Ōkami"
                        )
                        add_log(f"Échec de sauvegarde : {exc}")

        elif event == "-pktsall-" and values["-pktsall-"]:
            selected = values["-pktsall-"][0]
            packet = next(
                (pkt for _, line, pkt in visible_packets if line == selected), None
            )
            if packet is None:
                add_log("Paquet expiré (liste rafraîchie) : détail indisponible.")
            else:
                sg.popup_scrolled(
                    packet.show(dump=True), title="Packet Details", size=(80, 20)
                )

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

    stop_capture()
    try:
        ani.event_source.stop()
    except Exception:
        pass
    window.close()


if __name__ == "__main__":
    run()
