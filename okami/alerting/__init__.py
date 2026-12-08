"""Canalisation des alertes de sécurité (Discord, Telegram, Slack, e-mail)."""
from . import channels, discord

__all__ = ["channels", "discord"]
