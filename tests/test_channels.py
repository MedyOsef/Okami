"""
Tests unitaires des canaux de notification (okami.alerting.channels).

Formatage pur + dispatch avec doubles injectés : aucun réseau, aucun envoi.
"""
from okami.alerting import channels


def test_format_alert_rule():
    text = channels.format_alert("scan", "203.0.113.7", "192.168.1.10",
                                 host="pc-bureau")
    assert "⚠️ Alerte sécurité" in text
    assert "Règle de détection" in text
    assert "203.0.113.7" in text
    assert "192.168.1.10 (pc-bureau)" in text


def test_format_alert_ml_with_details():
    text = channels.format_alert(
        "ml", "203.0.113.7", "198.51.100.9",
        details={"label": "attack", "proba": 0.87, "dport": 80,
                 "service": "http", "proto": "tcp", "pkts": 4,
                 "duration": 2},
    )
    assert "Détection IA" in text
    assert "attack (87%)" in text
    assert "198.51.100.9:80 (http)" in text
    assert "TCP" in text and "4 paquet(s)" in text


def test_format_alert_ml_defaults():
    """Un détail absent affiche des valeurs sûres, jamais de KeyError."""
    text = channels.format_alert("ml", "10.0.0.1", "10.0.0.2")
    assert "attack (0%)" in text
    assert ":?" in text


def test_channels_active_requires_all_fields():
    assert channels.Channels().active() == []
    assert channels.Channels(telegram_token="t").active() == []
    assert channels.Channels(telegram_token="t",
                             telegram_chat_id="42").active() == ["telegram"]
    assert channels.Channels(slack_webhook="https://x").active() == ["slack"]
    assert channels.Channels(
        smtp_host="mail.example", email_from="a@b.c",
        email_to="d@e.f",
    ).active() == ["email"]
    # SMTP incomplet (pas de destinataire) : inactif.
    assert channels.Channels(smtp_host="mail.example").active() == []


def test_active_lists_every_configured_channel():
    cfg = channels.Channels(
        telegram_token="t", telegram_chat_id="42",
        slack_webhook="https://x",
        smtp_host="mail.example", email_from="a@b.c", email_to="d@e.f",
    )
    assert cfg.active() == ["telegram", "slack", "email"]


def test_deliver_calls_every_sender():
    sent: list[str] = []
    senders = {
        "telegram": lambda text: sent.append(f"tg:{text}"),
        "slack": lambda text: sent.append(f"slack:{text}"),
    }
    failures = channels.deliver("bonjour", senders=senders)
    assert failures == []
    assert sent == ["tg:bonjour", "slack:bonjour"]


def test_deliver_isolates_failing_channel():
    """Un canal en panne n'empêche pas les autres d'être prévenus."""
    sent: list[str] = []

    def boom(text):
        raise OSError("réseau absent")

    senders = {
        "telegram": boom,
        "slack": lambda text: sent.append(text),
        "email": lambda text: sent.append(text),
    }
    failures = channels.deliver("alerte", senders=senders)
    assert len(failures) == 1
    assert failures[0].startswith("telegram: ")
    assert sent == ["alerte", "alerte"]  # slack + email toujours prévenus


def test_senders_for_only_configured_channels():
    cfg = channels.Channels(
        slack_webhook="https://hooks.slack.com/x",
        smtp_host="mail.example", email_from="a@b.c", email_to="d@e.f",
    )
    assert sorted(channels.senders_for(cfg)) == ["email", "slack"]
    assert channels.senders_for(channels.Channels()) == {}


def test_notify_queues_without_blocking():
    """La file est bornée : saturée, le message est écarté (capture libre)."""
    import queue as queue_mod

    q: queue_mod.Queue[str] = queue_mod.Queue(maxsize=1)
    channels.notify("premier", q=q)
    channels.notify("écarté", q=q)   # saturation : jamais de blocage
    assert q.qsize() == 1
    assert q.get_nowait() == "premier"
