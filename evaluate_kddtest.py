#!/usr/bin/env python
"""
Évaluation du modèle Ōkami sur KDDTest+ (NSL-KDD) — reste du lot 3.

Le notebook ``nsl-kdd/traning.ipynb`` s'entraîne sur KDDTrain+ mais n'a
jamais évalué sur l'ensemble de test officiel. Ce script rejoue le
pipeline **exact** de l'inférence de production (``okami.ml``) :

- mêmes 15 features (``ml.FEATURES``) ;
- mêmes encodages catégoriels (``ml.PROTOCOL_MAP`` / ``FLAG_MAP`` /
  ``SERVICE_MAP`` = index LabelEncoder sur KDDTrain+) ;
- même ``StandardScaler`` (``model/standard_scaler.pkl``, régénérable
  par ``fit_scaler.py``) ;

puis mesure les métriques binaires du modèle versionné sur KDDTest+ et
balaye les seuils de décision (le ``threshold`` de ``[ML]``) : précision,
rappel et F1 par seuil, avec le seuil maximisant le F1.

Usage :  .venv/Scripts/python evaluate_kddtest.py
Donnée : nsl-kdd/KDDTest+.txt (hors git, ~3,4 Mo).
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    precision_recall_fscore_support,
    roc_auc_score,
)

from okami import ml
from training.nslkdd import IDX, encode_row, load_rows

BASE_DIR = Path(__file__).resolve().parent
TEST_FILE = BASE_DIR / "nsl-kdd" / "KDDTest+.txt"

# Maps d'encodage = index LabelEncoder sur KDDTrain+ (cf. okami.ml) :
# évalue le pipeline de production tel quel, sans relire KDDTrain+.
ENCODERS = {
    "protocol_type": ml.PROTOCOL_MAP,
    "service": ml.SERVICE_MAP,
    "flag": ml.FLAG_MAP,
}


def build_xy(path: Path
             ) -> tuple[np.ndarray, np.ndarray, list[str], int]:
    """Construit X (15 features encodées), y_true binaire et les familles.

    Retourne aussi le nombre de valeurs catégorielles absentes des maps
    d'entraînement (encodées en -1, comme une classe inconnue d'un
    LabelEncoder).
    """
    x_rows: list[list[float]] = []
    y_rows: list[bool] = []      # True = attaque
    families: list[str] = []
    unknown = 0
    for row in load_rows(path):
        x_rows.append(encode_row(row, ENCODERS, ml.FEATURES))
        unknown += sum(
            1 for name in ENCODERS if row[IDX[name]] not in ENCODERS[name]
        )
        attack = row[IDX["attack"]]
        y_rows.append(attack != "normal")
        families.append(attack)
    return (np.asarray(x_rows, dtype=np.float64),
            np.asarray(y_rows, dtype=bool), families, unknown)


def threshold_sweep(y_true: np.ndarray, proba: np.ndarray,
                    thresholds) -> list[dict[str, float]]:
    """Métriques binaires pour chaque seuil de décision appliqué à ``proba``.

    ``y_true`` est booléen (True = attaque), ``proba`` = P(attaque).
    """
    rows: list[dict[str, float]] = []
    for threshold in thresholds:
        pred = proba >= threshold
        tp = int(np.sum(y_true & pred))
        fp = int(np.sum(~y_true & pred))
        fn = int(np.sum(y_true & ~pred))
        tn = int(np.sum(~y_true & ~pred))
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = (
            2 * precision * recall / (precision + recall)
            if precision + recall else 0.0
        )
        rows.append({
            "threshold": float(threshold),
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "accuracy": (tp + tn) / len(y_true) if len(y_true) else 0.0,
            "tp": float(tp), "fp": float(fp),
            "fn": float(fn), "tn": float(tn),
        })
    return rows


def best_by_f1(rows: list[dict[str, float]]) -> dict[str, float]:
    """Ligne de balayage au meilleur F1 (le premier en cas d'égalité)."""
    return max(rows, key=lambda r: r["f1"])


def main() -> int:
    if not TEST_FILE.exists():
        print(f"Donnée absente : {TEST_FILE}\n"
              f"Récupérez KDDTest+.txt (NSL-KDD) dans {TEST_FILE.parent}/")
        return 2
    if not ml.available:
        print(f"Modèle indisponible : {ml.unavailable_reason}")
        return 2
    if ml._scaler is None:
        print(f"StandardScaler absent : {ml.SCALER_FILE} "
              f"— régénérez-le avec fit_scaler.py")
        return 2

    x_test, y_true, families, unknown = build_xy(TEST_FILE)

    started = time.perf_counter()
    matrix = ml._scaler.transform(x_test)
    proba = ml._model.predict_proba(matrix)
    y_pred = ml._model.predict(matrix)
    elapsed = time.perf_counter() - started

    # Le notebook encode la cible en attack=0 / normal=1 : la colonne de
    # probabilité de l'attaque est ATTACK_INDEX (cf. okami.ml).
    attack_value = ml._model.classes_[ml.ATTACK_INDEX]
    pred_attack = y_pred == attack_value
    attack_proba = proba[:, ml.ATTACK_INDEX]

    accuracy = accuracy_score(y_true, pred_attack)
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, pred_attack, average="binary", pos_label=True,
        zero_division=0,
    )
    auc = roc_auc_score(y_true.astype(int), attack_proba)

    tp = int(np.sum(y_true & pred_attack))
    fp = int(np.sum(~y_true & pred_attack))
    fn = int(np.sum(y_true & ~pred_attack))
    tn = int(np.sum(~y_true & ~pred_attack))

    total = len(y_true)
    print("=" * 62)
    print(f"Évaluation KDDTest+ — {total:,} connexions".replace(",", " "))
    print(f"Modèle : {ml.MODEL_FILE.name}  "
          f"(15 features + scaler, inférence {elapsed:.1f} s)")
    print("=" * 62)
    print(f"Accuracy           : {accuracy:.4f}")
    print(f"Précision (attaque): {precision:.4f}")
    print(f"Rappel  (attaque)  : {recall:.4f}")
    print(f"F1      (attaque)  : {f1:.4f}")
    print(f"ROC AUC            : {auc:.4f}")
    print(f"Vrais positifs     : {tp:>7}")
    print(f"Positifs erronés   : {fp:>7}  (faux positifs)")
    print(f"Faux négatifs      : {fn:>7}  (attaques manquées)")
    print(f"Vrais négatifs     : {tn:>7}")
    if unknown:
        print(f"Valeurs catégorielles inconnues des maps : {unknown} "
              f"(encodées en -1)")

    # Balayage des seuils : le seuil de production ([ML] threshold) arbitre
    # précision (bruit) contre rappel (attaques manquées). Sur KDDTest+,
    # le F1 plafonne entre 0,50 et 0,64 puis chute à 0,65 (falaise de
    # rappel) : le défaut livré est 0,60, au milieu du plateau.
    sweep = threshold_sweep(y_true, attack_proba,
                            [0.5, 0.6, 0.7, 0.85, 0.9, 0.95])
    print("-" * 62)
    print("Seuil de décision (P(attaque) >= seuil) :")
    print(f"  {'seuil':>6} {'préc.':>6} {'rappel':>7} {'F1':>6} "
          f"{'FP':>6} {'FN':>6}")
    for row in sweep:
        print(f"  {row['threshold']:6.2f} {row['precision']:6.3f} "
              f"{row['recall']:7.3f} {row['f1']:6.3f} "
              f"{int(row['fp']):6d} {int(row['fn']):6d}")
    fine = threshold_sweep(
        y_true, attack_proba, [i / 100 for i in range(1, 100)],
    )
    best = best_by_f1(fine)
    print(f"  Meilleur F1 : seuil {best['threshold']:.2f} "
          f"(préc. {best['precision']:.3f}, rappel {best['recall']:.3f}, "
          f"F1 {best['f1']:.3f}) — défaut configuré : "
          f"{ml.config.ml_threshold:.2f}")

    # Rappel par famille d'attaque : où le modèle réussit / échoue.
    print("-" * 62)
    print("Rappel par famille d'attaque (10 premières par effectif) :")
    stats: dict[str, list[int]] = {}
    for family, is_attack, hit in zip(families, y_true, pred_attack,
                                      strict=True):
        if family == "normal":
            continue
        entry = stats.setdefault(family, [0, 0])
        entry[0] += 1
        entry[1] += int(is_attack and hit)
    for family, (support, hits) in sorted(
        stats.items(), key=lambda kv: -kv[1][0]
    )[:10]:
        print(f"  {family:<22} {hits * 100 / support:6.2f} %  "
              f"({hits}/{support})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
