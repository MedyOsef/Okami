"""
Notifications vers Telegram, Slack et e-mail (en plus de Discord).

Même contrat que ``okami.alerting.discord`` : l'envoi se fait dans une
thread dédiée, la file est bornée, la capture n'est jamais bloquée par le
réseau. Un canal défaillant n'empêche pas les autres (chaque envoi est
isolé par un ``try/except``).

Le formatage du message est une fonction pure (``format_alert``) : testable
sans réseau avec ``pytest``. Les identifiants viennent de ``okami.conf``
(section ``[Notify]``) — tout est vide par défaut, donc aucun envoi tant
que rien n'est renseigné.
"""
from __future__ import annotations

import queue
import smtplib
import threading
from collections.abc import Callable
from dataclasses import dataclass
from email.message import EmailMessage

import requests

from .. import config

logger = config.setup_logging()

WEBHOOK_TIMEOUT = 10  # secondes maximum d'attente d'une réponse
_queue: queue.Queue[str] = queue.Queue(maxsize=200)

_SUBJECT = "Ōkami — alerte de sécurité"


@dataclass(frozen=True)
class Channels:
    """Coordonnées des canaux de notification (vides = désactivés)."""

    telegram_token: str = ""
    telegram_chat_id: str = ""
    slack_webhook: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    email_from: str = ""
    email_to: str = ""
    email_tls: bool = True

    @classmethod
    def from_config(cls) -> Channels:
        return cls(
            telegram_token=config.notify_telegram_token,
            telegram_chat_id=config.notify_telegram_chat_id,
            slack_webhook=config.notify_slack_webhook,
            smtp_host=config.notify_smtp_host,
            smtp_port=config.notify_smtp_port,
            smtp_user=config.notify_smtp_user,
            smtp_password=config.notify_smtp_password,
            email_from=config.notify_email_from,
            email_to=config.notify_email_to,
            email_tls=config.notify_email_tls,
        )

    def active(self) -> list[str]:
        """Noms des canaux réellement configurés (lesquels seront utilisés)."""
        names: list[str] = []
        if self.telegram_token and self.telegram_chat_id:
            names.append("telegram")
        if self.slack_webhook:
            names.append("slack")
        if self.smtp_host and self.email_from and self.email_to:
            names.append("email")
        return names


# ---------------------------------------------------------------------------
# Formatage (pur)
# ---------------------------------------------------------------------------
def format_alert(kind: str, src_ip: str, dst_ip: str, host: str = "",
                 details: dict | None = None) -> str:
    """Texte d'une alerte pour les canaux texte (Telegram/Slack/e-mail).

    Les rapports (quotidien) ne passent pas par ici : leur texte complet
    est envoyé tel quel.
    """
    details = details or {}
    if kind == "ml":
        return (
            "🤖 Détection IA (XGBoost)\n"
            f"Menace   : {details.get('label', 'attack')} "
            f"({details.get('proba', 0):.0%})\n"
            f"Source   : {src_ip}\n"
            f"Cible    : {dst_ip}:{details.get('dport', '?')} "
            f"({details.get('service', '?')})\n"
            f"Flux     : {str(details.get('proto', '?')).upper()}, "
            f"{details.get('pkts', 0)} paquet(s), "
            f"{details.get('duration', 0)} s"
        )
    label = {"scan": "Règle de détection"}.get(kind, kind)
    return "\n".join([
        "⚠️ Alerte sécurité",
        f"Type     : {label}",
        f"Source   : {src_ip}",
        f"Cible    : {dst_ip}" + (f" ({host})" if host else ""),
    ])


# ---------------------------------------------------------------------------
# Envoi réel (un par canal, isolé des pannes)
# ---------------------------------------------------------------------------
def _send_telegram(cfg: Channels, text: str) -> None:
    url = f"https://api.telegram.org/bot{cfg.telegram_token}/sendMessage"
    response = requests.post(
        url,
        json={"chat_id": cfg.telegram_chat_id, "text": text},
        timeout=WEBHOOK_TIMEOUT,
    )
    if response.status_code >= 400:
        logger.warning("Telegram a répondu %s.", response.status_code)


def _send_slack(cfg: Channels, text: str) -> None:
    response = requests.post(
        cfg.slack_webhook, json={"text": text}, timeout=WEBHOOK_TIMEOUT
    )
    if response.status_code >= 400:
        logger.warning("Slack a répondu %s.", response.status_code)


def _send_email(cfg: Channels, text: str) -> None:
    message = EmailMessage()
    message["From"] = cfg.email_from
    message["To"] = cfg.email_to
    message["Subject"] = _SUBJECT
    message.set_content(text)
    with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port,
                      timeout=WEBHOOK_TIMEOUT) as smtp:
        if cfg.email_tls:
            smtp.starttls()
        if cfg.smtp_user:
            smtp.login(cfg.smtp_user, cfg.smtp_password)
        smtp.send_message(message)


def senders_for(cfg: Channels) -> dict[str, Callable[[str], None]]:
    """Mappe ``nom -> fonction d'envoi`` pour les canaux configurés."""
    senders: dict[str, Callable[[str], None]] = {}
    if "telegram" in cfg.active():
        senders["telegram"] = lambda text: _send_telegram(cfg, text)
    if "slack" in cfg.active():
        senders["slack"] = lambda text: _send_slack(cfg, text)
    if "email" in cfg.active():
        senders["email"] = lambda text: _send_email(cfg, text)
    return senders


def deliver(text: str, cfg: Channels | None = None,
            senders: dict[str, Callable[[str], None]] | None = None
            ) -> list[str]:
    """Envoie ``text`` sur chaque canal actif.

    Retourne la liste des échecs (``["telegram: raison", ...]``) : un
    canal en panne n'interrompt pas les autres. ``senders`` permet de
    substituer des doubles en test (aucun réseau).
    """
    cfg = cfg if cfg is not None else Channels.from_config()
    chosen = senders if senders is not None else senders_for(cfg)
    failures: list[str] = []
    for name, sender in chosen.items():
        try:
            sender(text)
        except Exception as exc:  # réseau absent, jeton révoqué, SMTP KO…
            failures.append(f"{name}: {exc}")
            logger.warning("Échec de notification %s : %s", name, exc)
    return failures


# ---------------------------------------------------------------------------
# Thread dédiée
# ---------------------------------------------------------------------------
def _worker():
    """Consomme la file : un message à la fois, sans bloquer l'application."""
    while True:
        text = _queue.get()
        try:
            failures = deliver(text)
            if failures:
                logger.warning("Canaux en échec : %s", ", ".join(failures))
        finally:
            _queue.task_done()


def notify(text: str, q: queue.Queue[str] | None = None) -> None:
    """Met un message en file (retour immédiat, jamais bloquant).

    ``q`` permet de tester le comportement de file sans toucher à la file
    réelle de la thread d'envoi.
    """
    target = _queue if q is None else q
    try:
        target.put_nowait(text)
    except queue.Full:
        logger.warning("File de notifications saturée : message non envoyé.")


threading.Thread(target=_worker, name="okami-notify", daemon=True).start()
