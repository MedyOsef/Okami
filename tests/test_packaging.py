"""
Tests du packaging (pyproject, ressources embarquées, recherche de conf).

Vérifie que ``pip install .`` livrera un paquet complet : point d'entrée,
modèle IA et assets dans les données du package, et que la localisation
d'``okami.conf`` reste déterministe.
"""
import tomllib

from okami import config

ROOT = config.BASE_DIR  # racine du dépôt (les tests tournent en source)


def _pyproject() -> dict:
    with open(ROOT / "pyproject.toml", "rb") as handle:
        return tomllib.load(handle)


# ------------------------------------------------------------------ pyproject
def test_project_metadata_and_entry_point():
    data = _pyproject()
    project = data["project"]
    assert project["name"] == "okami"
    assert project["requires-python"] == ">=3.12"
    # gui-scripts : sous Windows, pas de console noire pour l'interface.
    assert project["gui-scripts"]["okami"] == "okami.cli:main"


def test_entry_module_imports_without_window():
    """okami.cli s'importe sans ouvrir de fenêtre (l'UI reste paresseuse)."""
    from okami import cli

    assert callable(cli.main)


def test_runtime_dependencies_cover_the_app():
    deps = " ".join(_pyproject()["project"]["dependencies"]).lower()
    for package in ("freesimplegui", "scapy", "psutil", "matplotlib",
                    "pillow", "discord-webhook", "requests", "joblib",
                    "numpy", "scikit-learn", "xgboost"):
        assert package in deps, package


def test_package_data_includes_model_and_assets():
    data = _pyproject()
    globs = data["tool"]["setuptools"]["package-data"]["okami"]
    assert "model/*.pkl" in globs
    assert "assets/*" in globs


# --------------------------------------------------------------- ressources
def test_model_lives_inside_the_package():
    assert config.PACKAGE_DIR.name == "okami"
    model = config.PACKAGE_DIR / "model" / "xgboost_model.pkl"
    labels = config.PACKAGE_DIR / "model" / "label_encoder.pkl"
    scaler = config.PACKAGE_DIR / "model" / "standard_scaler.pkl"
    assert model.exists() and labels.exists() and scaler.exists()

    from okami import ml

    # Le chemin chargé par okami.ml est bien celui du package (et non
    # une ancienne racine du dépôt) : pip install et l'exé le trouvent.
    if ml.available:
        assert ml.MODEL_FILE == model
        assert ml.LABEL_FILE == labels
        assert ml.SCALER_FILE == scaler


def test_assets_live_inside_the_package():
    assert (config.PACKAGE_DIR / "assets" / "logo-7.png").exists()
    assert (config.PACKAGE_DIR / "assets" / "logo.ico").exists()


# ----------------------------------------------------------- localisation conf
def test_find_config_prefers_explicit_env_path(tmp_path):
    target = tmp_path / "custom.conf"
    assert config._find_config(str(target), cwd=tmp_path) == target


def test_find_config_uses_current_directory(tmp_path):
    (tmp_path / "okami.conf").write_text("[General]\n", encoding="utf-8")
    assert config._find_config("", cwd=tmp_path) == tmp_path / "okami.conf"


def test_find_config_falls_back_to_project_root(tmp_path):
    # Dossier courant sans okami.conf (même inexistant) → racine du dépôt.
    assert config._find_config("", cwd=tmp_path / "vide") == (
        config.BASE_DIR / "okami.conf"
    )
