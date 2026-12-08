"""
Ōkami — Intrusion Detection System assisté par intelligence artificielle.

Sous-modules :
- ``okami.config``        : lecture unique d'``okami.conf``
- ``okami.core``          : stockage de paquets borné, threads de capture
- ``okami.detection``     : règles de détection (scans, floods, score)
- ``okami.ml``            : extraction de features et inférence XGBoost
- ``okami.storage``       : historique SQLite et rapports
- ``okami.alerting``      : alertes Discord / Telegram / Slack / e-mail
- ``okami.ui``            : interface FreeSimpleGUI (point d'entrée)

Lancez le projet avec ``python okami.py`` (ou ``okami`` après ``pip install .``).
"""
from __future__ import annotations

import os
import sys

# SÉCURITÉ pythonw / exécutable sans console : sous Windows sans console,
# sys.stdout et sys.stderr valent None — le premier print() ou warning d'une
# bibliothèque lèverait AttributeError au chargement. On redirige vers le
# périphérique nul (les journaux restent dans le fichier de log).
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w", encoding="utf-8")

__version__ = "1.0.0"
