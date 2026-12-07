#!env/bin/python
"""
Point d'entrée d'Ōkami — lance l'interface graphique.

Toute la logique vit dans le package ``okami/`` :

    okami/core/       stockage de paquets borné, thread de capture
    okami/detection/  règles de détection (SYN / FIN / NULL / XMAS)
    okami/ml.py       extraction de features et inférence XGBoost
    okami/alerting/   alertes Discord asynchrones
    okami/ui/         interface FreeSimpleGUI (ce module n'ouvre aucune fenêtre)

Tests : python -m pytest (unitaires) — python test_okami.py (intégration).
"""
from okami.ui.app import main

if __name__ == "__main__":
    main()
