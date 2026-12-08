#!/usr/bin/env python
"""
Génère ``okami/model/standard_scaler.pkl`` : le StandardScaler du notebook
d'entraînement, indispensable à l'inférence.

Le notebook (``nsl-kdd/traning.ipynb``) entraîne le modèle sur des features
**scalées** (cellule « StandardScaler »), mais seul le modèle avait été
sauvegardé. Sans scaler, l'inférence reçoit des valeurs en unités brutes
alors que les points de découpe de l'arbre sont en unités scalées : les
prédictions deviennent quasi nulles (mesuré : accuracy 0,54 au lieu de
0,87 sur KDDTest+).

Le scaler du notebook n'est plus disponible, mais il est **reconstructible
à l'identique** : mêmes données (KDDTrain+), même split
(``test_size=0.1, random_state=43``), même fitting. ``StandardScaler``
est déterministe (moyenne / écart-type), donc ce fichier régénéré équivaut
à celui du notebook.

Usage :  .venv/Scripts/python fit_scaler.py
Donnée : nsl-kdd/KDDTrain+.txt (hors git, ~19 Mo).
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from okami import ml

BASE_DIR = Path(__file__).resolve().parent
TRAIN_FILE = BASE_DIR / "nsl-kdd" / "KDDTrain+.txt"

# Colonnes NSL-KDD (identiques au notebook).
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
CAT_COLUMNS = ("protocol_type", "service", "flag")


def load_rows(path: Path) -> list[list[str]]:
    rows: list[list[str]] = []
    with path.open(encoding="utf-8", newline="") as fh:
        for row in csv.reader(fh):
            if len(row) == len(COLUMNS):
                rows.append(row)
    return rows


def main() -> int:
    if not TRAIN_FILE.exists():
        print(f"Donnée absente : {TRAIN_FILE}\n"
              f"Récupérez KDDTrain+.txt (NSL-KDD) dans {TRAIN_FILE.parent}/")
        return 2

    rows = load_rows(TRAIN_FILE)

    # Encodage identique au notebook : LabelEncoder = index dans les
    # valeurs uniques triées (les maps d'okami.ml reproduisent ceci).
    encoders: dict[str, dict[str, int]] = {}
    for col in CAT_COLUMNS:
        values = sorted({r[IDX[col]] for r in rows})
        encoders[col] = {val: i for i, val in enumerate(values)}

    # 15 features « connectivity-based » dans l'ordre du modèle.
    x = np.asarray([
        [float(encoders[name].get(r[IDX[name]], -1))
         if name in encoders else float(r[IDX[name]])
         for name in ml.FEATURES]
        for r in rows
    ], dtype=np.float64)

    # Split exact du notebook (cellule « train_test_split ») : le scaler
    # n'est fit que sur les 90 % d'entraînement, jamais sur le test.
    x_train, _ = train_test_split(x, test_size=0.1, random_state=43)
    scaler = StandardScaler().fit(x_train)

    ml.SCALER_FILE.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(scaler, ml.SCALER_FILE)
    print(f"Scaler écrit : {ml.SCALER_FILE}")
    print(f"  {len(x_train)} lignes d'entraînement, "
          f"{len(ml.FEATURES)} features")
    print(f"  moyenne[0:5] = {np.round(scaler.mean_[:5], 3)}")
    print(f"  écart-type[0:5] = {np.round(scaler.scale_[:5], 3)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
