"""
Ōkami — Intrusion Detection System assisté par intelligence artificielle.

Sous-modules :
- ``okami.config``        : lecture unique d'``okami.conf``
- ``okami.core``          : stockage de paquets borné, thread de capture
- ``okami.detection``     : règles de détection (scans SYN/FIN/NULL/XMAS)
- ``okami.ml``            : extraction de features et inférence XGBoost
- ``okami.alerting``      : envoi des alertes Discord (asynchrone)
- ``okami.ui``            : interface FreeSimpleGUI (point d'entrée)

Lancez le projet avec ``python okami.py``.
"""
__version__ = "1.0.0"
