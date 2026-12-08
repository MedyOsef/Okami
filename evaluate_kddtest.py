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

puis mesure les métriques binaires du modèle versionné sur KDDTest+.

Usage :  .venv/Scripts/python evaluate_kddtest.py
Donnée : nsl-kdd/KDDTest+.txt (hors git, ~3,4 Mo).
"""
from __future__ import annotations

import csv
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

BASE_DIR = Path(__file__).resolve().parent
TEST_FILE = BASE_DIR / "nsl-kdd" / "KDDTest+.txt"

# Colonnes NSL-KDD (identiques au notebook, cellule « columns = [...] »).
COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes",
    "dst_bytes", "land", "wrong_fragment", "urgent", "hot",
    "num_failed_logins", "logged_in", "num_compromised", "root_shell",
    "su_attempted", "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate", "attack", "level",
]
IDX = {name: i for i, name in enumerate(COLUMNS)}
# Maps d'encodage = index LabelEncoder sur KDDTrain+ (cf. okami.ml).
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
    with path.open(encoding="utf-8", newline="") as fh:
        for row in csv.reader(fh):
            if len(row) != len(COLUMNS):
                continue
            values: list[float] = []
            for name in ml.FEATURES:
                if name in ENCODERS:
                    idx = ENCODERS[name].get(row[IDX[name]])
                    if idx is None:
                        idx = -1
                        unknown += 1
                    values.append(float(idx))
                else:
                    values.append(float(row[IDX[name]]))
            x_rows.append(values)
            attack = row[IDX["attack"]]
            y_rows.append(attack != "normal")
            families.append(attack)
    return (np.asarray(x_rows, dtype=np.float64),
            np.asarray(y_rows, dtype=bool), families, unknown)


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
