"""
Tests unitaires de la configuration (okami.config).

Portabilité des lectures de ``okami.conf`` : helpers, replis et example.
"""
import configparser
from pathlib import Path

from okami import config


def test_example_config_exists_and_parses():
    """okami.conf.example doit être valide et sans secret réel."""
    example = config.BASE_DIR / "okami.conf.example"
    assert example.exists(), "okami.conf.example doit être versionné"
    parser = configparser.ConfigParser()
    parser.read(example, encoding="utf-8")
    assert parser.has_section("General")
    assert parser.has_section("Files")
    assert parser.has_section("ML")


def test_example_has_no_real_webhook():
    example = config.BASE_DIR / "okami.conf.example"
    parser = configparser.ConfigParser()
    parser.read(example, encoding="utf-8")
    webhook = parser.get("General", "webhook_url", fallback="")
    assert "discord.com/api/webhooks" not in webhook, (
        "aucun webhook réel ne doit être versionné"
    )


def test_bool_parsing():
    assert config._as_bool("", True) is True
    assert config._as_bool("true", False) is True
    assert config._as_bool("YES", False) is True
    assert config._as_bool("1", False) is True
    assert config._as_bool("false", True) is False
    assert config._as_bool("n'importe quoi", True) is False


def test_int_parsing_and_fallback():
    assert config._as_int("42", 0) == 42
    assert config._as_int("-7", 0) == -7
    assert config._as_int("", 50) == 50
    assert config._as_int("pas-un-nombre", 50) == 50
    assert config._as_int(None, 50) == 50


def test_float_parsing_and_fallback():
    assert config._as_float("0.85", 0.0) == 0.85
    assert config._as_float("", 1.5) == 1.5
    assert config._as_float("abc", 1.5) == 1.5


def test_windows_rejects_unix_paths():
    """Un chemin Unix de okami.conf ne doit pas devenir C:\\var\\..."""
    if not config.IS_WINDOWS:
        return
    default = Path("C:/repli")
    assert config._as_path("/var/log/okami", default) == default
    assert config._as_path("/etc/okami", default) == default
    assert config._as_path("", default) == default
    # Un chemin Windows/relatif est accepté tel quel.
    assert config._as_path("C:/temp/x", default) == Path("C:/temp/x")


def test_ml_settings_are_sane():
    """Les réglages IA doivent rester dans des bornes utilisables."""
    assert isinstance(config.ml_enabled, bool)
    assert isinstance(config.ml_alert, bool)
    assert 0.0 <= config.ml_threshold <= 1.0
    assert config.ml_check_packets >= 1
    assert config.ml_min_packets >= 1


def test_dirs_are_creatable():
    """Les dossiers de journal et de capture existent après le chargement."""
    assert config.log_dir.is_dir()
    assert config.pcap_dir.is_dir()


def test_webhook_source_is_consistent():
    """La source annoncée correspond bien à la valeur exposée."""
    if config.webhook_url:
        assert config.webhook_source in {
            "variable OKAMI_WEBHOOK_URL",
            "okami.conf",
        }
    else:
        assert config.webhook_source == "aucune source"
