# Ōkami

**Intrusion Detection System en Python, assisté par intelligence artificielle.**

Ōkami capture le trafic réseau en temps réel (Scapy), détecte les scans de
ports classiques (SYN, FIN, NULL, XMAS) **et** les menaces classées par un
modèle **XGBoost** entraîné sur NSL-KDD, puis signale les alertes dans
l'interface et, si vous le souhaitez, sur Discord.

![Interface d'Ōkami](docs/screenshot.png)

## Fonctionnalités

- **Capture temps réel** : sélection d'interface, filtre BPF, export `.pcap`,
  mémoire bornée (20 000 paquets) — stable sur les captures longues.
- **Détection par règles** : scans SYN / FIN / NULL / XMAS, **scan UDP**,
  **balayage ICMP**, **découverte ARP** (arping), probes **port 0**,
  **floods** (SYN / UDP / ICMP, détection par *taux* de paquets/s),
  **désynchronisation TCP** (drapeaux RFC 793 interdits, ACK hors
  connexion) — fenêtre glissante, cooldown par IP, nos propres paquets
  ne déclenchent jamais d'alerte. Tous les seuils sont configurables
  (section `[Rules]` de `okami.conf`).
- **Score d'attaquant** : les alertes sont corrélées par IP sur une
  fenêtre longue (10 min) → menu **Outils → Top des sources suspectes**.
- **Détection par IA** : suivi des flux (5-tuple), reconstruction des
  **15 features NSL-KDD** attendues par le modèle, inférence XGBoost
  **tous les N paquets** (pas par paquet), panneau *MENACES IA* dédié.
  Livré en **mode observation** par défaut : les détections s'affichent sans
  rien envoyer, tant que le modèle n'est pas validé sur votre trafic.
- **Alertes Discord** : webhook asynchrone (jamais bloquant pour la capture),
  URLs de secrets hors du dépôt via `OKAMI_WEBHOOK_URL`.
- **Interface** : FreeSimpleGUI (fork LGPL de PySimpleGUI) + graphique
  Matplotlib des protocoles, barre d'état (flux IA, saturation mémoire).

## Installation

### 1. Prérequis

- Python 3.12+ (Windows principalement ; Linux/macOS fonctionnent avec
  libpcap)
- **Npcap** sous Windows (requis par Scapy pour la capture) :
  <https://nmap.org/npcap/> — cochez « Install in API-compatible mode »
- Les tests de capture réelle demandent des **droits administrateur**.

### 2. Environnement virtuel et dépendances

```powershell
python -m venv .venv
.\.venv\Scripts\activate          # Windows
pip install -r requirements.txt
pip install -r requirements-dev.txt   # tests + lint + typage (optionnel)
```

Sous Linux/macOS : `source .venv/bin/activate` puis les mêmes `pip install`.

### 3. Configuration

```powershell
cp okami.conf.example okami.conf   # Windows : copy okami.conf.example okami.conf
```

Éditez `okami.conf` :

| Section    | Réglage       | Rôle                                          |
|------------|---------------|-----------------------------------------------|
| `[General]` | `interface`  | interface réseau par défaut                   |
| `[General]` | `webhook_url`| webhook Discord (**vide** = alertes locales)  |
| `[Files]`   | `login_path` / `pcap_path` | journaux et captures              |
| `[ML]`      | `enabled`    | active l'IA                                   |
| `[ML]`      | `threshold`  | probabilité minimum d'attaque (0.85)          |
| `[ML]`      | `check_packets` | paquets entre deux inférences (50)         |
| `[ML]`      | `alert`      | `true` = envoyer les détections IA sur Discord |
| `[Rules]`   | `window` / `purge_every` | fenêtre glissante (20 s) et purge mémoire |
| `[Rules]`   | `*_threshold` | seuils par règle (`syn_threshold`, `udp_threshold`, `arp_threshold`, …) |
| `[Rules]`   | `flood_window` + `*_flood_rate` | taux maximal de paquets/s par rafale |
| `[Rules]`   | `score_window` / `score_top` | fenêtre et taille du top des suspects |

> **Secrets** : `okami.conf` n'est **jamais** commité (ignoré par git). Pour
> garder le webhook hors de tout fichier, exportez la variable
> `OKAMI_WEBHOOK_URL` — elle est **prioritaire** sur `okami.conf` :
>
> ```powershell
> $env:OKAMI_WEBHOOK_URL = "https://discord.com/api/webhooks/..."
> ```

### 4. Lancer

```powershell
python okami.py     # en administrateur sous Windows (Npcap l'exige)
```

## Tests

```powershell
python -m pytest        # 72 tests unitaires, sans fenêtre ni capture (5 s)
python test_okami.py    # tests d'intégration : fenêtre + capture réelle
```

Les tests unitaires couvrent toutes les règles de détection (scans,
recon, floods, désynchronisation, score) sur paquets synthétiques, le
bornage mémoire, la lecture de configuration et l'extraction des
15 features / l'inférence IA.

## Architecture

```
okami.py                 point d'entrée (python okami.py)
okami/
├── config.py            lecture unique d'okami.conf (seul endroit qui lit le fichier)
├── ml.py                suivi de flux, 15 features NSL-KDD, inférence XGBoost
├── core/
│   ├── packets.py       stockage de paquets borné et thread-safe
│   └── capture.py       thread de capture unique (Scapy), callbacks purs
├── detection/
│   ├── rules.py          RuleSet : seuils lus dans okami.conf [Rules]
│   ├── scans.py          scans SYN / FIN / NULL / XMAS
│   ├── recon.py          scan UDP, ping sweep ICMP, ARP, port 0
│   ├── floods.py         rafales par taux (paquets/s, fenêtre courte)
│   ├── desync.py         drapeaux TCP invalides, ACK hors connexion
│   └── score.py          score d'attaquant (top des sources suspectes)
├── alerting/
│   └── discord.py       envoi asynchrone des alertes (file + délai max)
└── ui/
    └── app.py           fenêtre FreeSimpleGUI + boucle d'événements
tests/                   tests pytest (aucune fenêtre ouverte)
model/                   xgboost_model.pkl + label_encoder.pkl (NSL-KDD)
nsl-kdd/                 notebook d'entraînement (non versionné)
```

La règle d'or : **la thread de capture ne touche jamais Tk**. Elle dépose ses
messages dans une file (`ui_queue`) ; seule la boucle d'événements les applique.

## CI

Chaque push lance `.github/workflows/ci.yml` : `ruff` (lint), `mypy` (typage)
et `pytest` (tests unitaires).

## Avertissement

Un modèle entraîné sur NSL-KDD appliqué à du trafic réel produit des faux
positifs. C'est pour cela que l'IA démarre en **mode observation**
(`[ML] alert = false`) : observez les détections, puis passez `alert = true`
une fois le modèle validé sur votre réseau.

## Licence

Voir [LICENSE](LICENSE).
