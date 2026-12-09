"""
Lecture et encodage des jeux NSL-KDD (``KDDTrain+`` / ``KDDTest+``).

Les 43 colonnes, le chargement CSV et l'encodage « LabelEncoder » sont
partagés par ``training/train.py``, ``fit_scaler.py`` et
``evaluate_kddtest.py`` : une seule définition, aucune dérive entre le
réentraînement, la régénération du scaler et l'évaluation.
"""
from __future__ import annotations

import csv
from pathlib import Path

# Colonnes NSL-KDD (identiques au notebook d'entraînement).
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
    """Lit un jeu NSL-KDD (CSV sans en-tête) ; les lignes tronquées sont ignorées."""
    rows: list[list[str]] = []
    with path.open(encoding="utf-8", newline="") as fh:
        for row in csv.reader(fh):
            if len(row) == len(COLUMNS):
                rows.append(row)
    return rows


def fit_encoders(rows: list[list[str]]) -> dict[str, dict[str, int]]:
    """Reproduit ``sklearn.LabelEncoder.fit`` sur les colonnes catégorielles.

    LabelEncoder classe les valeurs par ordre alphabétique : l'index est la
    position dans les valeurs uniques **triées** (les maps d'``okami.ml``
    reproduisent exactement ceci, vérifié contre ``KDDTrain+.txt``).
    """
    return {
        col: {val: i for i, val in enumerate(sorted({r[IDX[col]] for r in rows}))}
        for col in CAT_COLUMNS
    }


def encode_row(row: list[str], encoders: dict[str, dict[str, int]],
               features: list[str]) -> list[float]:
    """Vecteur de ``features`` pour une ligne : catégorielles encodées.

    Une valeur absente de l'encodeur (classe inconnue à l'entraînement) est
    encodée en -1, comme le ferait ``LabelEncoder.transform`` face à une
    classe nouvelle — sauf qu'il lèverait une erreur.
    """
    vector: list[float] = []
    for name in features:
        if name in encoders:
            vector.append(float(encoders[name].get(row[IDX[name]], -1)))
        else:
            vector.append(float(row[IDX[name]]))
    return vector


def is_attack(label: str) -> bool:
    """Binarisation du notebook : tout sauf « normal » est une attaque."""
    return label != "normal"
