"""
Tests du pipeline d'entraînement (training/) : encodage NSL-KDD partagé,
pipeline scaler + XGBoost, courbe PR.

Tout tourne sur des données synthétiques : les jeux NSL-KDD réels (~25 Mo)
ne sont pas versionnés.
"""
from __future__ import annotations

import numpy as np

import evaluate_kddtest as ev
from training import nslkdd
from training import train as train_mod


def _row(**overrides: str) -> list[str]:
    """Ligne NSL-KDD valide (43 colonnes) surchargée par colonne."""
    row = ["0"] * len(nslkdd.COLUMNS)
    row[nslkdd.IDX["protocol_type"]] = "tcp"
    row[nslkdd.IDX["service"]] = "http"
    row[nslkdd.IDX["flag"]] = "SF"
    row[nslkdd.IDX["attack"]] = "neptune"
    row[nslkdd.IDX["src_bytes"]] = "200"
    for key, value in overrides.items():
        row[nslkdd.IDX[key]] = value
    return row


# ------------------------------------------------------ chargement / encodage
def test_load_rows_ignores_truncated_lines(tmp_path):
    path = tmp_path / "KDDTest+.txt"
    complete = ",".join(_row())
    truncated = ",".join(_row()[:-1])          # 42 colonnes au lieu de 43
    path.write_text(f"{complete}\n{truncated}\n", encoding="utf-8")

    rows = nslkdd.load_rows(path)
    assert len(rows) == 1
    assert len(rows[0]) == len(nslkdd.COLUMNS)


def test_fit_encoders_is_sorted_like_label_encoder():
    """LabelEncoder = index dans les valeurs uniques triées (alphabétique)."""
    rows = [_row(protocol_type="udp"), _row(protocol_type="tcp"),
            _row(protocol_type="icmp")]
    encoders = nslkdd.fit_encoders(rows)
    assert encoders["protocol_type"] == {"icmp": 0, "tcp": 1, "udp": 2}


def test_encode_row_uses_encoders_and_numeric_values():
    encoders = nslkdd.fit_encoders([_row(), _row(service="smtp")])
    vec = nslkdd.encode_row(
        _row(service="smtp", src_bytes="200"), encoders,
        ["protocol_type", "service", "src_bytes"],
    )
    assert vec == [0.0, 1.0, 200.0]    # tcp=0, smtp=1, src_bytes brut


def test_encode_row_unknown_category_is_minus_one():
    """Valeur inconnue à l'entraînement → -1 (classe jamais vue)."""
    encoders = nslkdd.fit_encoders([_row(), _row(service="smtp")])
    assert nslkdd.encode_row(_row(service="gopher"), encoders,
                             ["service"]) == [-1.0]


def test_is_attack_binarisation():
    assert nslkdd.is_attack("neptune")
    assert nslkdd.is_attack("smurf")
    assert not nslkdd.is_attack("normal")


# ------------------------------------------------------------ entraînement
def test_train_model_fits_scaler_and_model():
    rng = np.random.default_rng(0)
    x = rng.normal(size=(80, 15))
    y = (rng.random(80) < 0.3).astype(int)     # 0 = attaque, 1 = normal

    model, scaler = train_mod.train_model(x, y)
    assert scaler.n_features_in_ == 15
    assert model.n_features_in_ == 15
    assert list(model.classes_) == [0, 1]      # cible encodée comme le notebook


def test_classification_metrics_are_coherent():
    y_true = np.array([True, True, False, False])
    proba = np.array([0.9, 0.2, 0.7, 0.1])
    m = train_mod.classification_metrics(y_true, proba, threshold=0.5)

    assert m["tp"] == 1 and m["fn"] == 1       # attaque détectée / manquée
    assert m["fp"] == 1 and m["tn"] == 1       # normal pris pour attaque
    assert 0.0 <= m["accuracy"] <= 1.0
    assert 0.0 <= m["precision"] <= 1.0
    assert 0.0 <= m["auc"] <= 1.0
    assert m["tp"] + m["fp"] + m["fn"] + m["tn"] == 4


def test_classification_metrics_accepts_integer_targets():
    """La cible du notebook est en entiers (0 = attaque) : pas de ~y cassé."""
    y_true = np.array([0, 1, 0, 1])
    proba = np.array([0.9, 0.9, 0.1, 0.1])
    m = train_mod.classification_metrics(y_true, proba)
    assert m["tp"] == 1 and m["tn"] == 1 and m["fp"] == 1 and m["fn"] == 1


def test_as_attack_bool_does_not_invert_labels():
    """0 = attaque : un simple astype(bool) inverserait les métriques."""
    y = np.array([0, 1, 0])                   # attaque, normal, attaque
    assert list(train_mod.as_attack_bool(y)) == [True, False, True]
    # Piège attrapé : astype(bool) donnerait l'inverse.
    assert not np.array_equal(train_mod.as_attack_bool(y), y.astype(bool))


def test_save_pr_curve_writes_png(tmp_path):
    y = np.array([True, False] * 20)
    proba = np.linspace(0.0, 1.0, 40)
    path = tmp_path / "pr_curve.png"

    ap = train_mod.save_pr_curve(y, proba, path)
    assert 0.0 <= ap <= 1.0
    assert path.exists() and path.stat().st_size > 0


# ------------------------------------------------------------------ CLI
def test_main_without_data_files_returns_2(tmp_path, monkeypatch):
    missing = tmp_path / "KDDTrain+.txt"
    monkeypatch.setattr(train_mod, "TRAIN_FILE", missing)
    monkeypatch.setattr(train_mod, "TEST_FILE", missing)
    assert train_mod.main([]) == 2


# ------------------------------------------------------- balayage de seuils
def test_threshold_sweep_counts():
    y_true = np.array([True, True, False, False])
    proba = np.array([0.9, 0.2, 0.7, 0.1])
    rows = ev.threshold_sweep(y_true, proba, [0.5])
    assert len(rows) == 1
    row = rows[0]
    assert row["threshold"] == 0.5
    assert (row["tp"], row["fp"], row["fn"], row["tn"]) == (1, 1, 1, 1)
    assert row["precision"] == 0.5 and row["recall"] == 0.5
    assert row["f1"] == 0.5 and row["accuracy"] == 0.5


def test_threshold_sweep_low_threshold_detects_more():
    """Abaisser le seuil : rappel qui monte, jamais l'inverse."""
    y_true = np.array([True, False] * 10)
    proba = np.linspace(0.05, 0.95, 20)
    rows = ev.threshold_sweep(y_true, proba, [0.2, 0.5, 0.8])
    recalls = [r["recall"] for r in rows]
    assert recalls == sorted(recalls, reverse=True)


def test_best_by_f1_picks_maximum():
    rows = [
        {"threshold": 0.3, "f1": 0.80},
        {"threshold": 0.6, "f1": 0.89},
        {"threshold": 0.9, "f1": 0.85},
    ]
    assert ev.best_by_f1(rows)["threshold"] == 0.6
