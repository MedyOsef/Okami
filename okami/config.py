"""
Configuration d'Okami.

Lit ``okami.conf`` une seule fois et expose les réglages sous forme de
variables simples à importer. C'est le seul endroit du projet qui lit le
fichier de configuration : aucun réglage n'est codé en dur dans le code
applicatif, et les chemins sont adaptés au système d'exploitation.
"""
from __future__ import annotations

import configparser
import logging
import os
import platform
from datetime import date
from pathlib import Path

# Racine du projet : ce module vit dans okami/, d'où le « parent.parent »
# (okami.conf et les outils du dépôt se trouvent à la racine).
BASE_DIR = Path(__file__).resolve().parent.parent
# Dossier du package : modèle et assets sont DANS le package (okami/model,
# okami/assets) — un seul emplacement pour la source, pip install et
# l'exécutable PyInstaller (les ressources embarquées suivent __file__).
PACKAGE_DIR = Path(__file__).resolve().parent
IS_WINDOWS = platform.system() == "Windows"


def _find_config(env_path: str = "", cwd: Path | None = None) -> Path:
    """Chemin d'``okami.conf`` : variable ``OKAMI_CONF``, dossier courant,
    puis racine du projet (dépôt source)."""
    if env_path:
        return Path(env_path).expanduser()
    cwd = Path.cwd() if cwd is None else cwd
    local = cwd / "okami.conf"
    if local.exists():
        return local
    return BASE_DIR / "okami.conf"


CONFIG_FILE = _find_config(os.environ.get("OKAMI_CONF", "").strip())

# Replis utilisés quand okami.conf n'indique rien d'utilisable sur ce système.
if IS_WINDOWS:
    _local = Path(os.environ.get("LOCALAPPDATA") or BASE_DIR)
    DEFAULT_LOG_DIR = _local / "okami" / "logs"
    DEFAULT_PCAP_DIR = _local / "okami" / "pcapfiles"
else:
    DEFAULT_LOG_DIR = Path("/var/log/okami")
    DEFAULT_PCAP_DIR = Path("/etc/okami/pcapfiles")

_config = configparser.ConfigParser()
_config.read(CONFIG_FILE, encoding="utf-8")


def _get(section: str, option: str, default: str = "") -> str:
    """Valeur d'une option, ou ``default`` si elle est absente ou vide."""
    if _config.has_option(section, option):
        return _config.get(section, option).strip()
    return default


def _as_bool(value: str, default: bool = False) -> bool:
    if not value:
        return default
    return value.lower() in {"1", "true", "yes", "on"}


def _as_int(value: str, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_float(value: str, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _as_path(value: str, default: Path) -> Path:
    """Convertit un chemin de configuration en ``Path`` utilisable ici."""
    if not value:
        return default
    # Un chemin Unix écrit dans okami.conf ne peut pas servir sous Windows :
    # Path("/var/log/okami") y deviendrait C:\\var\\log\\okami et échouerait
    # sur les droits d'écriture.
    if IS_WINDOWS and value.startswith(("/var", "/etc", "/usr", "/opt")):
        return default
    return Path(value).expanduser()


def _ensure_dir(path: Path, *fallbacks: Path) -> Path:
    """Crée le dossier demandé, ou le premier repli inscriptible."""
    for candidate in (path, *fallbacks, BASE_DIR):
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            return candidate
        except OSError:
            continue
    return BASE_DIR


# --- Réglages lus dans okami.conf -------------------------------------------
interface = _get("General", "interface")
admin_name = _get("General", "admin_name")

# Webhook Discord : la variable d'environnement prime sur okami.conf, pour
# que le secret puisse vivre hors du dépôt (voir ROADMAP, lot 4).
_env_webhook = os.environ.get("OKAMI_WEBHOOK_URL", "").strip()
_conf_webhook = _get("General", "webhook_url")
webhook_url = _env_webhook or _conf_webhook
if _env_webhook:
    webhook_source = "variable OKAMI_WEBHOOK_URL"
elif _conf_webhook:
    webhook_source = "okami.conf"
else:
    webhook_source = "aucune source"

if not CONFIG_FILE.exists():
    print(
        f"[Okami] {CONFIG_FILE} absent : "
        "copiez okami.conf.example vers okami.conf et renseignez-le."
    )

rule_file = _get("Files", "rule_file")
log_enabled = _as_bool(_get("Files", "login"), True)

# --- Intelligence artificielle (section [ML]) -------------------------------
# ml_alert = false : mode observation — les détections s'affichent et se
# journalisent, mais rien n'est envoyé sur Discord.
ml_enabled = _as_bool(_get("ML", "enabled"), True)
ml_alert = _as_bool(_get("ML", "alert"), False)
# Seuil par défaut issu du balayage KDDTest+ (evaluate_kddtest.py) : F1
# maximal sur un plateau 0,50-0,64, avec une falaise de rappel dès 0,65.
# 0,60 est au milieu du plateau — 0,85 ne gagnait que 3 points de
# précision pour 8 points de rappel perdus.
ml_threshold = _as_float(_get("ML", "threshold"), 0.60)
ml_check_packets = max(1, _as_int(_get("ML", "check_packets"), 50))
ml_min_packets = max(1, _as_int(_get("ML", "min_packets"), 4))

# --- Règles de détection (section [Rules]) ---------------------------------
# Les seuils vivaient en constantes dans le code : maintenant configurables.
rule_window = max(0.1, _as_float(_get("Rules", "window"), 20.0))
rule_purge_every = max(1, _as_int(_get("Rules", "purge_every"), 1_000))

# Scans TCP (fenêtre glissante de rule_window secondes)
rule_syn_threshold = max(1, _as_int(_get("Rules", "syn_threshold"), 20))
rule_fin_threshold = max(1, _as_int(_get("Rules", "fin_threshold"), 5))
rule_null_threshold = max(1, _as_int(_get("Rules", "null_threshold"), 5))
rule_xmas_threshold = max(1, _as_int(_get("Rules", "xmas_threshold"), 5))

# Découverte : scan UDP, balayage ICMP, ARP, port 0
rule_udp_threshold = max(1, _as_int(_get("Rules", "udp_threshold"), 10))
rule_icmp_threshold = max(1, _as_int(_get("Rules", "icmp_threshold"), 10))
rule_arp_threshold = max(1, _as_int(_get("Rules", "arp_threshold"), 10))
rule_port0_threshold = max(1, _as_int(_get("Rules", "port0_threshold"), 5))

# Rafales : fenêtre courte, nombre maximal de paquets par seconde et par IP
rule_flood_window = max(0.1, _as_float(_get("Rules", "flood_window"), 1.0))
rule_syn_flood_rate = max(1, _as_int(_get("Rules", "syn_flood_rate"), 100))
rule_udp_flood_rate = max(1, _as_int(_get("Rules", "udp_flood_rate"), 1_000))
rule_icmp_flood_rate = max(1, _as_int(_get("Rules", "icmp_flood_rate"), 100))

# Désynchronisation TCP (drapeaux impossibles, ACK hors connexion)
rule_desync_invalid = _as_bool(_get("Rules", "desync_invalid"), True)
rule_desync_ack_threshold = max(
    1, _as_int(_get("Rules", "desync_ack_threshold"), 10)
)
# Délai de grâce après le démarrage de la capture : les connexions déjà
# établies n'ont jamais vu leur SYN, on adopte les flux inconnus pendant
# cette durée au lieu de les compter comme « ACK hors connexion ».
rule_desync_ack_grace = max(
    0.0, _as_float(_get("Rules", "desync_ack_grace"), 30.0)
)
# Score d'attaquant : corrélation des alertes par IP (fenêtre longue)
rule_score_window = max(1.0, _as_float(_get("Rules", "score_window"), 600.0))
rule_score_top = max(1, _as_int(_get("Rules", "score_top"), 10))

# --- Performances et robustesse (section [Performance]) ---------------------
# Échantillonnage : au-delà de ce débit, on ne traite qu'un paquet sur N
# (la capture reste comptée, la détection et l'affichage ralentissent).
perf_sample = _as_bool(_get("Performance", "sample"), True)
perf_sample_threshold = max(1, _as_int(_get("Performance", "sample_threshold_pps"),
                                       5_000))
perf_sample_max_step = min(64, max(1, _as_int(
    _get("Performance", "sample_max_step"), 8
)))
# Watchdog : contrôle périodique des threads de capture (secondes).
perf_watchdog_interval = max(1.0, _as_float(
    _get("Performance", "watchdog_interval"), 5.0
))

# --- Canaux de notification (section [Notify]) ------------------------------
# Discord vit dans [General] (webhook_url) ; ces canaux s'y ajoutent.
# Tout est vide par défaut : aucun envoi tant que rien n'est renseigné.
notify_telegram_token = _get("Notify", "telegram_token")
notify_telegram_chat_id = _get("Notify", "telegram_chat_id")
notify_slack_webhook = _get("Notify", "slack_webhook")
notify_smtp_host = _get("Notify", "smtp_host")
notify_smtp_port = max(1, _as_int(_get("Notify", "smtp_port"), 587))
notify_smtp_user = _get("Notify", "smtp_user")
notify_smtp_password = _get("Notify", "smtp_password")
notify_email_from = _get("Notify", "email_from")
notify_email_to = _get("Notify", "email_to")
notify_email_tls = _as_bool(_get("Notify", "email_tls"), True)

# --- Persistance des alertes (section [Storage]) ----------------------------
# Historique horodaté des alertes (SQLite), requêtes et exports CSV/JSON.
storage_enabled = _as_bool(_get("Storage", "enabled"), True)
storage_retention_days = max(1, _as_int(_get("Storage", "retention_days"), 30))
# Rapport quotidien Discord : heure locale d'envoi (0-23), -1 = désactivé.
report_hour = _as_int(_get("Storage", "report_hour"), -1)

# Chemins : ceux de okami.conf s'ils sont utilisables, sinon les replis.
log_dir = _ensure_dir(
    _as_path(_get("Files", "login_path"), DEFAULT_LOG_DIR),
    DEFAULT_LOG_DIR,
    BASE_DIR / "logs",
)
pcap_dir = _ensure_dir(
    _as_path(_get("Files", "pcap_path"), DEFAULT_PCAP_DIR),
    DEFAULT_PCAP_DIR,
    BASE_DIR / "captures",
)

# La base d'alertes vit à côté des journaux (répertoire toujours inscriptible).
# ``db_path`` désigne le FICHIER ; on garantit l'existence de son dossier.
_db_file = _as_path(_get("Storage", "db_path"), log_dir / "alerts.db")
if _db_file.suffix == "":  # un dossier a été indiqué : on y met le fichier
    _db_file = _db_file / "alerts.db"
_ensure_dir(_db_file.parent, log_dir, BASE_DIR)
storage_db_path = _db_file

# --- Rotation des PCAP (section [Pcap]) -------------------------------------
# Écriture continue sur disque en fichiers bornés : capture de longue durée
# sans croissance mémoire (l'export .pcap manuel reste disponible).
pcap_rotate_enabled = _as_bool(_get("Pcap", "enabled"), False)
pcap_rotate_max_mb = max(1, _as_int(_get("Pcap", "max_mb"), 100))
pcap_rotate_queue = max(100, _as_int(_get("Pcap", "queue_size"), 2_000))
pcap_rotate_dir = _ensure_dir(
    _as_path(_get("Pcap", "dir"), pcap_dir), pcap_dir, BASE_DIR
)

# --- Bannissement des sources suspectes (section [Ban]) ---------------------
# off      : rien ; simulate : décisions auditées, pare-feu intact (défaut) ;
# active   : netsh/iptables réellement exécutés (administrateur requis).
ban_mode = _get("Ban", "mode", "simulate").strip().lower()
if ban_mode not in ("off", "simulate", "active"):
    ban_mode = "simulate"       # faute de frappe -> jamais de blocage réel
# Déclencheur combiné : score d'alertes + corroboration IA, ou rafale massive.
ban_score_threshold = max(1, _as_int(_get("Ban", "score_threshold"), 5))
ban_burst_threshold = max(
    ban_score_threshold, _as_int(_get("Ban", "burst_threshold"), 15)
)
ban_ia_proba = min(1.0, max(0.0, _as_float(_get("Ban", "ia_proba"), 0.95)))
ban_duration = max(1.0, _as_float(_get("Ban", "duration"), 3_600.0))
# Liste blanche : IP ou CIDR séparés par des virgules, jamais bannies.
ban_whitelist = [
    entry.strip()
    for entry in _get("Ban", "whitelist").split(",")
    if entry.strip()
]

_logger: logging.Logger | None = None


def setup_logging() -> logging.Logger:
    """Journal fichier (UTF-8) + console. Appels multiples sans effet."""
    global _logger
    if _logger is not None:
        return _logger

    logger = logging.getLogger("okami")
    logger.setLevel(logging.INFO)
    formatter = logging.Formatter("%(asctime)s - %(message)s")

    if log_enabled:
        try:
            file_handler = logging.FileHandler(
                log_dir / f"log_{date.today().isoformat()}.log",
                encoding="utf-8",  # évite UnicodeEncodeError sous Windows
            )
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
        except OSError as exc:  # droits insuffisants : on garde la console
            print(f"[Okami] Journal fichier inaccessible : {exc}")

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    logger.propagate = False
    _logger = logger
    return logger
