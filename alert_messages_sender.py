"""
Envoi des alertes de sécurité vers un webhook Discord.

L'envoi se fait dans une thread dédiée, avec un délai maximum d'attente :
la capture de paquets n'est jamais bloquée par l'accès réseau, même si
Discord est lent ou indisponible.

L'URL du webhook est lue depuis ``okami.conf`` (section ``[General]``) via
le module ``config`` — elle n'est plus codée en dur ici.
"""
import locale
import platform
import queue
import socket
import threading
from datetime import datetime

from discord_webhook import DiscordEmbed, DiscordWebhook

import config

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


def _send_now(src_ip, dst_ip, host):
    """Émet réellement l'alerte. Appelé uniquement depuis la thread dédiée."""
    if not config.webhook_url:
        logger.info("Aucun webhook configuré : alerte enregistrée localement.")
        return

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


def _worker():
    """Consomme la file d'attente : une alerte à la fois, sans bloquer l'app."""
    while True:
        src_ip, dst_ip, host = _queue.get()
        try:
            _send_now(src_ip, dst_ip, host)
        except Exception as exc:  # réseau absent, webhook révoqué, ...
            logger.warning("Échec de l'envoi de l'alerte Discord : %s", exc)
        finally:
            _queue.task_done()


def send_message(src_ip, dst_ip, host=hostname):
    """Met l'alerte en file d'attente. Retourne immédiatement, jamais bloquant."""
    try:
        _queue.put_nowait((src_ip, dst_ip, host))
    except queue.Full:
        logger.warning("File d'alertes saturée : alerte non envoyée.")


threading.Thread(target=_worker, name="okami-alerts", daemon=True).start()
