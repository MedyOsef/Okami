"""
Envoi des alertes de sécurité vers un webhook Discord.

L'envoi se fait dans une thread dédiée, avec un délai maximum d'attente :
la capture de paquets n'est jamais bloquée par l'accès réseau, même si
Discord est lent ou indisponible.

L'URL du webhook est lue via le module ``okami.config`` — variable
d'environnement ``OKAMI_WEBHOOK_URL`` d'abord, puis ``okami.conf``.
"""
import locale
import platform
import queue
import socket
import threading
from datetime import datetime

from discord_webhook import DiscordEmbed, DiscordWebhook

from .. import config

logger = config.setup_logging()

hostname = socket.gethostname()

WEBHOOK_TIMEOUT = 10  # secondes maximum d'attente d'une réponse Discord
_queue: "queue.Queue[tuple]" = queue.Queue(maxsize=200)

# Les mois en français dans l'horodatage (paquet de langue optionnel).
try:
    locale.setlocale(
        locale.LC_TIME,
        "fr_FR" if platform.system() == "Windows" else "fr_FR.utf8",
    )
except locale.Error:
    pass  # paquet de langue absent : on garde la locale par défaut


def _send_now(src_ip, dst_ip, host, kind="scan", details=None):
    """Émet réellement l'alerte. Appelé uniquement depuis la thread dédiée."""
    if not config.webhook_url:
        logger.info("Aucun webhook configuré : alerte enregistrée localement.")
        return

    if kind == "ml":
        details = details or {}
        webhook = DiscordWebhook(
            url=config.webhook_url,
            timeout=WEBHOOK_TIMEOUT,
            content="🤖 Détection IA : une menace a été identifiée par le "
                    "modèle XGBoost.",
        )
        embed = DiscordEmbed(
            title="Alerte IA — XGBoost",
            description="Menace détectée par l'analyse machine learning.",
            color="ff9900",
        )
        embed.add_embed_field(
            name="Menace",
            value=f"{details.get('label', 'attack')} "
                  f"({details.get('proba', 0):.0%})",
        )
        embed.add_embed_field(name="Adresse IP Source", value=str(src_ip))
        embed.add_embed_field(
            name="Destination",
            value=f"{dst_ip}:{details.get('dport', '?')} "
                  f"({details.get('service', '?')})",
        )
        embed.add_embed_field(
            name="Flux",
            value=f"{details.get('proto', '?').upper()}, "
                  f"{details.get('pkts', 0)} paquets, "
                  f"{details.get('duration', 0)} s",
        )
        embed.add_embed_field(
            name="Horodatage",
            value=datetime.now().strftime("%d %B %Y %Hh:%Mm:%Ss"),
        )
    else:
        webhook = DiscordWebhook(
            url=config.webhook_url,
            timeout=WEBHOOK_TIMEOUT,
            content="⚠️ Alerte : une activité suspecte a été détectée.",
        )
        embed = DiscordEmbed(
            title="Alerte Sécurité",
            description="Une menace d'intrusion a été détectée.",
            color="03b2f8",
        )
        embed.add_embed_field(name="Type d'attaque", value="Scan de port")
        embed.add_embed_field(name="Adresse IP Source", value=str(src_ip))
        embed.add_embed_field(name="Sur", value=f"{host} ({dst_ip})")
        embed.add_embed_field(
            name="Horodatage",
            value=datetime.now().strftime("%d %B %Y %Hh:%Mm:%Ss"),
        )
    webhook.add_embed(embed)

    response = webhook.execute()
    if response is not None and response.status_code >= 400:
        logger.warning("Discord a répondu %s pour l'alerte.", response.status_code)


def _send_report_now(content):
    """Envoie un rapport (texte brut). Appelé depuis la thread dédiée."""
    if not config.webhook_url:
        logger.info("Aucun webhook configuré : rapport non envoyé.")
        return
    webhook = DiscordWebhook(
        url=config.webhook_url,
        timeout=WEBHOOK_TIMEOUT,
        content=content,
    )
    response = webhook.execute()
    if response is not None and response.status_code >= 400:
        logger.warning("Discord a répondu %s pour le rapport.", response.status_code)


def _worker():
    """Consomme la file d'attente : un message à la fois, sans bloquer l'app."""
    while True:
        item = _queue.get()
        try:
            kind = item[0]
            if kind == "report":
                _send_report_now(item[1])
            else:
                _, src_ip, dst_ip, host, details = item
                _send_now(src_ip, dst_ip, host, kind, details)
        except Exception as exc:  # réseau absent, webhook révoqué, ...
            logger.warning("Échec de l'envoi de l'alerte Discord : %s", exc)
        finally:
            _queue.task_done()


def send_message(src_ip, dst_ip, host=hostname, kind="scan", details=None):
    """Met l'alerte en file d'attente. Retourne immédiatement, jamais bloquant.

    ``kind`` vaut ``"scan"`` (alerte de règle) ou ``"ml"`` (détection IA) ;
    ``details`` porte les champs spécifiques à l'alerte IA.
    """
    try:
        _queue.put_nowait((kind, src_ip, dst_ip, host, details))
    except queue.Full:
        logger.warning("File d'alertes saturée : alerte non envoyée.")


def send_report(content):
    """Met un rapport (texte brut) en file d'attente, comme une alerte."""
    try:
        _queue.put_nowait(("report", content))
    except queue.Full:
        logger.warning("File d'alertes saturée : rapport non envoyé.")


threading.Thread(target=_worker, name="okami-alerts", daemon=True).start()
