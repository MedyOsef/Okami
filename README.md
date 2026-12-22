# Ōkami

**Intrusion Detection System en Python, assisté par intelligence artificielle.**

Ōkami capture le trafic réseau en temps réel (Scapy), détecte les scans de
ports classiques (SYN, FIN, NULL, XMAS) **et** les menaces classées par un
modèle **XGBoost** entraîné sur NSL-KDD, puis signale les alertes dans
l'interface et, si vous le souhaitez, sur Discord.

![Démonstration d'Ōkami : démarrage de la capture et trafic en temps réel](docs/demo.gif)

## Fonctionnalités

- **Capture temps réel** : sélection d'interface, filtre BPF, export
  **`.pcapng`** (recommandé) ou **`.pcap`** selon l'extension choisie
  dans le dialogue « Save Capture »,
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
- **Bannissement** (`[Ban]`) : moteur de décision combinant score
  d'alertes + corroboration IA (ou rafale massive), liste blanche
  configurable (IP/CIDR) et audit complet (journal + historique).
  **Simulation par défaut** : les blocages sont audités sans jamais
  modifier le pare-feu ; le blocage réel (`active`, netsh/iptables)
  ne s'active que si vous le demandez explicitement.
- **Rejeu PCAP hors ligne** (`replay_pcap.py`, ou menu
  **Outils → Rejouer un PCAP...** dans l'app) : rejoue un fichier
  `.pcap` dans tous les détecteurs avec ses horodatages d'origine
  (règles, score, IA en option `--ml`), sans capture réseau — analyse
  a posteriori, tests sur trafic réel et démos. `--local-ip` exclut
  vos IP, `--json` exporte le rapport.
- **Persistance** : historique SQLite des alertes (`[Storage]`, rétention
  configurable), **exports CSV/JSON**, **tableau de bord** (débit, uptime,
  protocoles, top des sources) et **rapport quotidien** envoyé sur Discord
  à l'heure choisie (`report_hour`).
- **Notifications multiples** : Discord (webhook) **+ Telegram + Slack +
  e-mail** (`[Notify]`) — canaux indépendants, un canal en panne n'arrête
  pas les autres, tout passe par une thread dédiée.
- **Rotation des PCAP** (`[Pcap]`) : écriture continue sur disque en
  fichiers de 100 Mo → capture illimitée sans croissance mémoire.
- **Performances** (section `[Performance]`) : liste des paquets en
  **widget virtuel** (5 000 lignes sans reconstruction complète),
  **échantillonnage automatique** au-delà d'un débit seuil (un paquet
  sur 2/4/8 est écarté, tout reste compté), **watchdog** qui relance les
  threads de capture arrêtées sans prévenir, et **mesures** en barre
  d'état (µs/paquet, débit, mémoire résidente).
- **Multi-interfaces** : case « Toutes les interfaces » → une thread de
  capture par interface en simultané, IPs locales de chacune exclues des
  alertes, interface en échec signalée sans arrêter les autres.
- **Détection par IA** : suivi des flux (5-tuple), reconstruction des
  **15 features NSL-KDD** attendues par le modèle, inférence XGBoost
  **tous les N paquets** (pas par paquet), panneau *MENACES IA* dédié.
  Livré en **mode observation** par défaut : les détections s'affichent sans
  rien envoyer, tant que le modèle n'est pas validé sur votre trafic.
- **Alertes Discord** : webhook asynchrone (jamais bloquant pour la capture),
  URLs de secrets hors du dépôt via `OKAMI_WEBHOOK_URL`.
- **Interface** : FreeSimpleGUI (fork LGPL de PySimpleGUI), thème sombre
  type VS Code (panneaux titrés, accent bleu, Segoe UI/Consolas) +
  graphique Matplotlib des protocoles dans la même palette, barre
  d'état (flux IA, saturation mémoire), menu **Outils** (tableau de
  bord, top des suspects, rejeu PCAP, exports CSV/JSON, rapport
  quotidien).
- **Cœur Rust (fondations + capture live + pont Python)** : le crate
  `core-rs/` relit `.pcap` et `.pcapng`, lit `okami.conf` (`[Rules]`),
  applique les treize règles hors de Python et sort en texte ou JSONL, sans
  dépendance externe ; avec la feature `live`, il capture aussi sur une
  interface via Npcap/libpcap chargés dynamiquement. Le pont
  `okami/core/rust_core.py` pilote le binaire en sous-processus JSONL (repli
  sur le moteur Python s'il manque), en rejeu comme en live en streaming
  (`LiveSession`/`stream_live` : alertes au fil de l'eau et arrêt propre) ;
  `replay_pcap.py` l'utilise en mode automatique (`--engine auto|python|rust`),
  le rejeu de l'interface graphique bascule sur le cœur Rust dès qu'il est
  compilé (sans IA active) et `compare_cores.py` vérifie la concordance des
  deux moteurs sur une même capture (les treize règles concordent sur corpus
  synthétique). Mesuré à 1 M de paquets en 0,85 s sur une capture synthétique
  — voir [`core-rs/README.md`](core-rs/README.md).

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
| `[ML]`      | `threshold`  | probabilité minimum d'attaque (0.60, optimum F1 sur KDDTest+) |
| `[ML]`      | `check_packets` | paquets entre deux inférences (50)         |
| `[ML]`      | `alert`      | `true` = envoyer les détections IA sur Discord |
| `[Rules]`   | `window` / `purge_every` | fenêtre glissante (20 s) et purge mémoire |
| `[Rules]`   | `*_threshold` | seuils par règle (`syn_threshold`, `udp_threshold`, `arp_threshold`, …) |
| `[Rules]`   | `flood_window` + `*_flood_rate` | taux maximal de paquets/s par rafale (`udp_flood_rate` = 1000, large pour le QUIC) |
| `[Rules]`   | `desync_ack_grace` | grâce au démarrage (30 s) : pas d'alerte « ACK hors connexion » sur les connexions déjà établies |
| `[Rules]`   | `score_window` / `score_top` | fenêtre et taille du top des suspects |
| `[Storage]` | `enabled` / `retention_days` | historique SQLite et durée de rétention |
| `[Storage]` | `db_path` / `report_hour` | fichier de base ; heure du rapport quotidien |
| `[Notify]`  | `telegram_*`, `slack_webhook` | canaux Telegram et Slack |
| `[Notify]`  | `smtp_*`, `email_*` | envoi d'alertes par e-mail |
| `[Pcap]`    | `enabled` / `max_mb` / `dir` | rotation des captures sur disque |
| `[Ban]`     | `mode`                     | `off` / `simulate` (défaut, audité sans blocage) / `active` (pare-feu réel) |
| `[Ban]`     | `score_threshold` / `burst_threshold` / `ia_proba` | déclencheur combiné score + IA, ou rafale massive |
| `[Ban]`     | `whitelist` / `duration`   | IP/CIDR jamais bannies ; durée d'un blocage (s, déblocage auto) |
| `[Performance]` | `sample` / `sample_threshold_pps` | échantillonnage au-delà du débit |
| `[Performance]` | `watchdog_interval` | fréquence du contrôle des threads |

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

**Alternatives d'installation** (lot 9) :

```powershell
pip install .        # puis : okami   — commande graphique, sans console
pipx install .       # environnement isolé (recommandé sur un poste dédié)
python build_exe.py  # exécutable autonome → dist/Okami/Okami.exe
```

Le modèle IA et l'interface sont **embarqués dans le paquet**
(`okami/model/`, `okami/assets/`) : rien à copier à côté de
l'installation, la même règle de chemin (`config.PACKAGE_DIR`) valant
pour la source, `pip install` et l'exécutable. `okami.conf` est
recherché dans l'ordre : variable d'environnement `OKAMI_CONF`, dossier
courant, puis racine du dépôt — sans aucun fichier,Ōkami démarre avec
les réglages par défaut (un message le signale dans le panneau de log).

## Tests

```powershell
python -m pytest        # 131 tests unitaires, sans fenêtre ni capture (~8 s)
python test_okami.py    # tests d'intégration : fenêtre + capture réelle
```

Les tests unitaires couvrent toutes les règles de détection (scans,
recon, floods, désynchronisation, score) sur paquets synthétiques, le
bornage mémoire, la persistance SQLite et ses exports, les rapports et
canaux de notification, la rotation des PCAP, les mesures de performance
et le watchdog de capture, la lecture de configuration, le packaging
(pyproject, ressources embarquées) et l'extraction des 15 features /
l'inférence IA.

## Architecture

```
okami.py                 point d'entrée source (python okami.py)
okami/
├── config.py            lecture unique d'okami.conf (seul endroit qui lit le fichier)
├── cli.py               point d'entrée « okami » installé (boîte d'erreur fatale)
├── ml.py                suivi de flux, 15 features NSL-KDD, inférence XGBoost
├── model/               xgboost_model.pkl + label_encoder.pkl +
│                        standard_scaler.pkl (NSL-KDD)
├── assets/              logo et icône (embarqués dans le paquet)
├── core/
│   ├── packets.py       stockage de paquets borné et thread-safe
│   ├── capture.py       threads de capture (multi-interfaces + watchdog)
│   ├── metrics.py       temps de traitement, débit, échantillonnage
│   ├── pcap_writer.py   rotation des PCAP (fichiers tournants de 100 Mo)
│   ├── ban.py           bannissement : décision combinée, simulation, pare-feu
│   └── replay.py        rejeu PCAP hors ligne (horodatages d'origine)
├── detection/
│   ├── rules.py          RuleSet : seuils lus dans okami.conf [Rules]
│   ├── scans.py          scans SYN / FIN / NULL / XMAS
│   ├── recon.py          scan UDP, ping sweep ICMP, ARP, port 0
│   ├── floods.py         rafales par taux (paquets/s, fenêtre courte)
│   ├── desync.py         drapeaux TCP invalides, ACK hors connexion
│   └── score.py          score d'attaquant (top des sources suspectes)
├── storage/
│   ├── alerts.py         historique SQLite + exports CSV/JSON
│   └── report.py         rapports purs (quotidien, tableau de bord)
├── alerting/
│   ├── discord.py        envoi asynchrone Discord (file + délai max)
│   └── channels.py       Telegram / Slack / e-mail (mêmes files)
└── ui/
    └── app.py           fenêtre FreeSimpleGUI + boucle d'événements
tests/                   tests pytest (aucune fenêtre ouverte)
build_exe.py             construction de l'exécutable PyInstaller
fit_scaler.py            régénère model/standard_scaler.pkl (depuis KDDTrain+)
evaluate_kddtest.py      évaluation du modèle sur KDDTest+
replay_pcap.py           rejeu hors ligne d'un fichier .pcap (Python ou Rust)
compare_cores.py         comparaison croisée Python/Rust sur une capture
training/                réentraînement reproductible (remplace le notebook)
├── nslkdd.py            colonnes NSL-KDD, encodage partagé par les scripts
└── train.py             entraînement + évaluation + docs/pr_curve.png
nsl-kdd/                 notebook d'entraînement versionné (jeu de données hors git)
core-rs/                 cœur Rust : lecture pcap/pcapng, détection, CLI
```

La règle d'or : **la thread de capture ne touche jamais Tk**. Elle dépose ses
messages dans une file (`ui_queue`) ; seule la boucle d'événements les applique.

## CI

Chaque push lance `.github/workflows/ci.yml` : `ruff` (lint), `mypy` (typage)
et `pytest` (tests unitaires).

## Contribuer

1. Fourchette puis branche courte et ciblée (un lot de la
   [ROADMAP](ROADMAP.md) par branche).
2. Avant de proposer : `python -m ruff check .`, `python -m mypy`,
   `python -m pytest` — les trois doivent passer, puis
   `python test_okami.py` (intégration, fenêtre réelle).
3. Aucun secret dans les commits : `okami.conf` est ignoré, le webhook vit
   dans `OKAMI_WEBHOOK_URL`.
4. Mettez à jour `README.md` (fonctionnalités, arborescence) et
   `ROADMAP.md` (lot coché) dans le même commit que le code.

## Avertissement

Un modèle entraîné sur NSL-KDD appliqué à du trafic réel produit des faux
positifs. C'est pour cela que l'IA démarre en **mode observation**
(`[ML] alert = false`) : observez les détections, puis passez `alert = true`
une fois le modèle validé sur votre réseau.

### Évaluation du modèle

Le modèle est évalué sur **KDDTest+** (22 544 connexions NSL-KDD) avec le
pipeline exact de production (15 features, mêmes encodages, même
`StandardScaler`) :

```
.venv/Scripts/python evaluate_kddtest.py
```

| Accuracy | Précision | Rappel | F1 | ROC AUC |
|---|---|---|---|---|
| 0,866 | 0,852 | 0,927 | 0,888 | 0,931 |

(Taux calculés au seuil par défaut de `predict`, soit 0,50.)

Le script affiche aussi le rappel par famille d'attaque (neptune, smurf,
satan, …) et le détail TP/FP/FN/TN. Le `StandardScaler` utilisé à
l'inférence (`okami/model/standard_scaler.pkl`) est régénérable à
l'identique avec `fit_scaler.py` (donnée : `nsl-kdd/KDDTrain+.txt`).

**Seuil de décision** : le script balaye aussi les seuils de
`[ML] threshold`. Le F1 plafonne entre 0,50 et 0,64 (0,888) puis chute
dès 0,65 (rappel 0,922 → 0,885) ; à 0,85 on ne gagne que 3 points de
précision (0,883) pour 8 points de rappel perdus (0,842). Le défaut
livré est donc **0,60**, au milieu du plateau. Nuance : KDDTest+
contient 57 % d'attaques, bien plus qu'un réseau réel — la précision
réelle y sera moindre, d'où le mode observation par défaut.

### Réentraîner le modèle

`training/train.py` remplace le notebook (`nsl-kdd/traning.ipynb`) :
mêmes données (`KDDTrain+`), même split (90/10, seed 43), mêmes
15 features, mêmes hyperparamètres (ceux du `GridSearchCV` du notebook).
Il évalue le modèle entraîné sur le split interne **et** sur
`KDDTest+`, et écrit la courbe précision–rappel dans
[`docs/pr_curve.png`](docs/pr_curve.png) :

```
.venv/Scripts/python training/train.py            # entraîne + évalue
.venv/Scripts/python training/train.py --install  # + remplace okami/model/*.pkl
```

> ⚠️ Réentraîner avec la version actuelle de xgboost ne redonne pas le
> modèle versionné à l'identique (mesuré le 09/12/2026 : split interne
> 0,9985 d'accuracy, KDDTest+ AUC 0,972 / AP 0,974, mais rappel 0,685 au
> seuil 0,5 contre 0,927 pour le modèle livré). Le `--install` est donc
> à utiliser en connaissance de cause, puis à revalider avec
> `evaluate_kddtest.py`.

## Licence

Voir [LICENSE](LICENSE).
