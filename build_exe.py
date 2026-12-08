#!/usr/bin/env python3
"""
Construit l'exécutable autonome d'Ōkami (Windows, mode fenêtré).

Usage (une fois) :

    pip install -r requirements-dev.txt
    python build_exe.py

Sortie : ``dist/Okami/Okami.exe`` — copiez le dossier ``Okami/`` tel quel
sur la machine cible (aucune installation Python requise, Npcap restant
nécessaire à la capture).

Choix de conception :
- **onedir** (et non onefile) : xgboost/sklearn pèsent plusieurs centaines
  de Mo — extraire à chaque démarrage ralentirait inutilement l'app ;
- **noconsole** : interface graphique, pas de console noire (les erreurs
  fatales passent par ``okami/cli.py`` → boîte de dialogue) ;
- les ressources (``okami/model``, ``okami/assets``) sont copiées sous
  ``_internal/okami/…`` : ``config.PACKAGE_DIR`` (``__file__``) les trouve
  sans aucun chemin codé en dur.
"""
from __future__ import annotations

import os
from pathlib import Path

import PyInstaller.__main__

ROOT = Path(__file__).resolve().parent
SEP = os.pathsep  # « ; » sous Windows, « : » ailleurs

PyInstaller.__main__.run(
    [
        str(ROOT / "okami.py"),
        "--name=Okami",
        "--onedir",
        "--noconsole",
        f"--icon={ROOT / 'okami' / 'assets' / 'logo.ico'}",
        # Ressources embarquées : même emplacement que dans le dépôt.
        f"--add-data={ROOT / 'okami' / 'model'}{SEP}okami/model",
        f"--add-data={ROOT / 'okami' / 'assets'}{SEP}okami/assets",
        # L'IA : joblib ne résout xgboost/sklearn qu'au DÉSÉRIALISATION des
        # pickles (jamais importés statiquement) — PyInstaller ne les voit
        # pas sans aide (sinon : « No module named 'xgboost' » au premier
        # lancement). xgboost : entrée de graphe ciblée (un collect-all
        # exécuterait xgboost.testing, qui lance pytest au chargement) +
        # collecte des DLL de xgboost/lib ; sklearn : sous-modules + hooks.
        "--hidden-import=xgboost.sklearn",
        "--collect-data=xgboost",
        "--collect-all=sklearn",
        # Les pickles numpy anciens (modèle, LabelEncoder) importent
        # numpy.core.* — sous-paquet de compat numpy 2 jamais chargé par le
        # code statique : sans lui, « No module named 'numpy.core.multiarray' ».
        "--collect-submodules=numpy.core",
        # Artefacts hors de la racine (dossier build/ ignoré par git).
        f"--distpath={ROOT / 'dist'}",
        f"--workpath={ROOT / 'build'}",
        f"--specpath={ROOT / 'build'}",
        "--noconfirm",
        "--clean",
    ]
)

print(f"\nExécutable : {ROOT / 'dist' / 'Okami' / 'Okami.exe'}")
