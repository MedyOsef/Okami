#!env/bin/python
"""
Point d'entrée d'Ōkami — lance l'interface graphique.

Toute la logique vit dans le package ``okami/`` :

    okami/core/       stockage de paquets borné, threads de capture, métriques
    okami/detection/  règles de détection (scans, floods, score)
    okami/storage/    historique SQLite, rapports, exports
    okami/ml.py       extraction de features et inférence XGBoost
    okami/alerting/   alertes Discord / Telegram / Slack / e-mail
    okami/ui/         interface FreeSimpleGUI (ce module n'ouvre aucune fenêtre)

Installation : ``pip install .`` puis commande ``okami`` (voir okami/cli.py).

Tests : python -m pytest (unitaires) — python test_okami.py (intégration).
"""
from okami.cli import main

if __name__ == "__main__":
    main()
