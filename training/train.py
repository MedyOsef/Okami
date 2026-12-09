#!/usr/bin/env python
"""
Entraînement du modèle Ōkami sur NSL-KDD — remplace ``nsl-kdd/traning.ipynb``.

Pipeline **identique** au notebook, en code versionné et rejouable :

1. ``KDDTrain+.txt`` → binarisation (normal / attack) + encodage des
   colonnes catégorielles (LabelEncoder = index des valeurs triées) ;
2. split 90/10 (``test_size=0.1, random_state=43``) ;
3. 15 features « connectivity-based » (``okami.ml.FEATURES``) ;
4. ``StandardScaler`` fit **uniquement** sur le split d'entraînement ;
5. ``XGBClassifier`` avec les hyperparamètres retenus par le
   ``GridSearchCV`` du notebook ;
6. évaluation sur le split interne **et** sur ``KDDTest+`` (22 544
   connexions), courbe précision–rappel écrite dans ``docs/pr_curve.png``.

Usage :
    python training/train.py              # entraîne + évalue + courbe PR
    python training/train.py --install    # + remplace okami/model/*.pkl

``--install`` écrase ``xgboost_model.pkl``, ``label_encoder.pkl`` et
``standard_scaler.pkl`` : les anciens fichiers restent récupérables via
git. Les données NSL-KDD (~25 Mo) ne sont pas versionnées.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Racine du projet sur sys.path : « python training/train.py » fonctionne
# aussi bien que « python -m training.train ».
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import joblib  # noqa: E402
import matplotlib  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    accuracy_score,
    average_precision_score,
    precision_recall_curve,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split  # noqa: E402
from sklearn.preprocessing import LabelEncoder, StandardScaler  # noqa: E402
from xgboost import XGBClassifier  # noqa: E402

matplotlib.use("Agg")  # noqa: E402  (aucune fenêtre : sauvegarde fichier)
from matplotlib import pyplot as plt  # noqa: E402

from okami import ml  # noqa: E402
from training.nslkdd import (  # noqa: E402
    IDX,
    encode_row,
    fit_encoders,
    is_attack,
    load_rows,
)

BASE_DIR = _ROOT
TRAIN_FILE = BASE_DIR / "nsl-kdd" / "KDDTrain+.txt"
TEST_FILE = BASE_DIR / "nsl-kdd" / "KDDTest+.txt"
CURVE_FILE = BASE_DIR / "docs" / "pr_curve.png"

# Cible encodée comme le notebook (LabelEncoder trié : « attack » avant
# « normal ») → attack = 0, normal = 1. C'est la classe 0 que la
# production détecte (okami.ml.ATTACK_INDEX).
ATTACK, NORMAL = 0, 1

# Hyperparamètres retenus par le GridSearchCV du notebook (f1).
MODEL_KWARGS = {
    "random_state": 42,
    "colsample_bytree": 0.5,
    "learning_rate": 0.1,
    "max_depth": 6,
    "n_estimators": 128,
    "subsample": 0.8,
}


def train_model(x_train: np.ndarray, y_train: np.ndarray
                ) -> tuple[XGBClassifier, StandardScaler]:
    """Scaler fit sur le split d'entraînement, puis XGBoost (pipeline du notebook)."""
    scaler = StandardScaler().fit(x_train)
    model = XGBClassifier(**MODEL_KWARGS)
    model.fit(scaler.transform(x_train), y_train)
    return model, scaler


def attack_proba(model, scaler, x: np.ndarray) -> np.ndarray:
    """P(attaque) = colonne « attack » de ``predict_proba`` (cf. okami.ml)."""
    matrix = scaler.transform(x)
    proba = model.predict_proba(matrix)
    return proba[:, list(model.classes_).index(ATTACK)]


def classification_metrics(y_true: np.ndarray, proba: np.ndarray,
                           threshold: float = 0.5) -> dict[str, float]:
    """Accuracy / précision / rappel / F1 / AUC + matrice de confusion."""
    y_true = np.asarray(y_true, dtype=bool)   # ~y_true n'est sûr que sur bool
    y_pred = proba >= threshold
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="binary", pos_label=True, zero_division=0,
    )
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "auc": float(roc_auc_score(y_true.astype(int), proba)),
        "tp": float(np.sum(y_true & y_pred)),
        "fp": float(np.sum(~y_true & y_pred)),
        "fn": float(np.sum(y_true & ~y_pred)),
        "tn": float(np.sum(~y_true & ~y_pred)),
    }


def save_pr_curve(y_true: np.ndarray, proba: np.ndarray, path: Path) -> float:
    """Écrit la courbe précision–rappel et retourne l'average precision."""
    precision, recall, _ = precision_recall_curve(y_true, proba)
    ap = float(average_precision_score(y_true, proba))
    prevalence = float(np.mean(y_true))

    fig, ax = plt.subplots(figsize=(6, 4))
    ax.plot(recall, precision, color="tab:orange", lw=2,
            label=f"modèle (AP = {ap:.3f})")
    ax.axhline(prevalence, ls="--", lw=1, color="grey",
               label=f"aléatoire (prévalence {prevalence:.2f})")
    ax.set_xlabel("Rappel")
    ax.set_ylabel("Précision")
    ax.set_title("Courbe précision–rappel — Ōkami sur KDDTest+")
    ax.set_xlim(0.0, 1.0)
    ax.set_ylim(0.0, 1.0)
    ax.grid(alpha=0.3)
    ax.legend(loc="lower left")
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return ap


def print_metrics(title: str, m: dict[str, float]) -> None:
    print(f"\n{title}")
    print("-" * len(title))
    print(f"  Accuracy  : {m['accuracy']:.4f}")
    print(f"  Précision : {m['precision']:.4f}")
    print(f"  Rappel    : {m['recall']:.4f}")
    print(f"  F1        : {m['f1']:.4f}")
    print(f"  ROC AUC   : {m['auc']:.4f}")
    print(f"  TP {int(m['tp']):>6} · FP {int(m['fp']):>6} · "
          f"FN {int(m['fn']):>6} · TN {int(m['tn']):>6}")


def _encode(rows: list[list[str]], encoders) -> tuple[np.ndarray, np.ndarray]:
    x = np.asarray([encode_row(r, encoders, ml.FEATURES) for r in rows])
    y = np.asarray([
        ATTACK if is_attack(r[IDX["attack"]]) else NORMAL for r in rows
    ])
    return x, y


def as_attack_bool(y: np.ndarray) -> np.ndarray:
    """Cible binaire des métriques : True = attaque.

    La cible du modèle est en entiers (**0** = attaque, convention du
    LabelEncoder du notebook) : un simple ``astype(bool)`` inverserait
    tout (0 → False), d'où cette conversion explicite.
    """
    return np.asarray(y) == ATTACK


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Entraîne le modèle Ōkami sur NSL-KDD "
                    "(remplace nsl-kdd/traning.ipynb).",
    )
    parser.add_argument("--install", action="store_true",
                        help="remplace okami/model/*.pkl par les artefacts "
                             "entraînés (récupérables via git)")
    args = parser.parse_args(argv)

    for path in (TRAIN_FILE, TEST_FILE):
        if not path.exists():
            print(f"Donnée absente : {path}\nRécupérez les jeux NSL-KDD "
                  f"(KDDTrain+.txt, KDDTest+.txt) dans {path.parent}/")
            return 2

    rows_train = load_rows(TRAIN_FILE)
    rows_test = load_rows(TEST_FILE)
    # Encodage fit sur KDDTrain+ seulement : KDDTest+ doit rester inconnu
    # du modèle (fuite de données sinon).
    encoders = fit_encoders(rows_train)
    x_all, y_all = _encode(rows_train, encoders)
    x_test, y_test = _encode(rows_test, encoders)

    x_train, x_holdout, y_train, y_holdout = train_test_split(
        x_all, y_all, test_size=0.1, random_state=43,
    )
    print(f"Entraînement : {len(x_train)} lignes (split 90/10, seed 43) · "
          f"{len(x_test)} lignes KDDTest+ · {len(ml.FEATURES)} features")

    model, scaler = train_model(x_train, y_train)

    holdout = classification_metrics(
        as_attack_bool(y_holdout), attack_proba(model, scaler, x_holdout),
    )
    print_metrics("Split interne du notebook (10 % de KDDTrain+)", holdout)

    test_proba = attack_proba(model, scaler, x_test)
    test_metrics = classification_metrics(as_attack_bool(y_test), test_proba)
    print_metrics("KDDTest+ (jeu de test officiel, 22 544 connexions)",
                  test_metrics)

    ap = save_pr_curve(as_attack_bool(y_test), test_proba, CURVE_FILE)
    print(f"\nCourbe précision–rappel : {CURVE_FILE} (AP = {ap:.4f})")

    if args.install:
        label_encoder = LabelEncoder().fit(["normal", "attack"])
        joblib.dump(model, ml.MODEL_FILE)
        joblib.dump(label_encoder, ml.LABEL_FILE)
        joblib.dump(scaler, ml.SCALER_FILE)
        print(f"Artefacts installés dans {ml.MODEL_FILE.parent} :")
        print(f"  {ml.MODEL_FILE.name} · {ml.LABEL_FILE.name} · "
              f"{ml.SCALER_FILE.name}")
        print("Relancez l'évaluation : python evaluate_kddtest.py")
    else:
        print("Artefacts non remplacés (utilisez --install pour installer).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
