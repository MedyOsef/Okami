# ROADMAP — Ōkami

> IDS en Python assisté par intelligence artificielle.
> Ce document fait le point sur l'existant, puis propose des évolutions
> classées par valeur ajoutée et par effort.

---

## 1. État des lieux

### ✅ Réalisé

**Fondations**
- `config.py` : lecture unique d'`okami.conf`, chemins adaptés à l'OS
  (fini `/var/log/okami` sous Windows), journal UTF-8.
- `requirements.txt` : dépendances réelles du projet, documentées.
- `.gitignore` : `__pycache__/`, `*.pyc`, artefacts générés, secrets.

**Fiabilité (`okami.py`)**
- **IA (lot 3)** : `ml.py` reconstruit les 15 features NSL-KDD par flux et
  lance XGBoost tous les N paquets ; panneau « MENACES IA », alerte Discord
  dédiée, mode observation par défaut (`[ML] alert = false`).
- La thread de capture ne touche plus à Tkinter : messages via `ui_queue`,
  appliqués par la boucle principale (`pump_ui` / `refresh_display`).
  → plus de plantage aléatoire lié aux mises à jour multi-threads.
- Une **seule** boucle d'événements (la boucle imbriquée « Start/Stop » a
  disparu) : tous les boutons restent utilisables pendant la capture.
- Mémoire bornée : `deque(maxlen=…)` pour les paquets (20 000), les alertes
  et les logs (500). Aucune croissance infinie sur capture longue.
- Une seule thread de capture, arrêt propre en moins d'une seconde
  (`sniff(timeout=1)`) : impossible d'avoir deux sniffers superposés.
- Le graphe lit des compteurs O(1) au lieu de recalculer tous les paquets
  chaque seconde.
- Plus d'écriture fichier ni de mise à jour d'interface par paquet.
- Alerte Discord **asynchrone** (thread dédiée, `timeout=10 s`) : la capture
  n'est plus bloquée par le réseau.
- Filtre BPF et interface réactifs, purge périodique des tables de détection
  (`scan_attempts`, `alerted_ips`).
- **Correctif faux positifs (08/12/2026)** : suivi des connexions TCP *avant*
  le filtre `local_srcs` (les SYN sortants étaient invisibles → ACK de retour
  alertés à tort), délai de grâce `desync_ack_grace` (30 s) au démarrage de
  la capture, et `udp_flood_rate` relevé à 1000 (le QUIC/HTTP3 légitime
  dépassait 300 paquets/s).
- **Correctif IA + évaluation KDDTest+ (08/12/2026)** : le
  `StandardScaler` du notebook n'avait jamais été sauvegardé — l'inférence
  envoyait des valeurs **brutes** au modèle entraîné sur des valeurs
  **scalées** (mesuré : accuracy 0,54 au lieu de 0,87 sur KDDTest+).
  `fit_scaler.py` régénère le scaler à l'identique (split
  `random_state=43`), `model/standard_scaler.pkl` est versionné et
  `ml.py` l'applique ; `evaluate_kddtest.py` mesure les métriques
  (accuracy 0,866 · F1 0,888 · AUC 0,931).
- **Réentraînement reproductible (09/12/2026)** : `training/train.py`
  remplace le notebook (même pipeline, courbe PR dans
  `docs/pr_curve.png`, AP 0,974) ; `training/nslkdd.py` factorise
  colonnes/encodage partagés par `fit_scaler.py` et
  `evaluate_kddtest.py`. Non installé : le modèle réentraîné diffère
  du livré (rappel KDDTest+ 0,685 vs 0,927 au seuil 0,5).
- **Seuil IA optimisé (09/12/2026)** : balayage des seuils dans
  `evaluate_kddtest.py` — F1 maximal (0,888) sur un plateau 0,50-0,64
  avec falaise de rappel dès 0,65 ; l'ancien défaut 0,85 perdait
  8 points de rappel (0,842) pour 3 points de précision (0,883).
  Défaut `[ML] threshold` abaissé à **0,60** (milieu du plateau ;
  meilleur seuil fin mesuré : 0,63, F1 0,889).
- **Rejeu PCAP hors ligne (09/12/2026)** : `okami/core/replay.py` +
  script `replay_pcap.py` — rejoue un `.pcap` dans les détecteurs avec
  les horodatages d'origine (fenêtres temporelles justes), option IA
  via `ml.infer(now=...)` pour les captures historiques ; rapports
  texte ou JSON, exclusion d'IP locales (`--local-ip`) et entrée de
  menu GUI **Outils → Rejouer un PCAP...** (thread dédié, refus si une
  capture est en cours — état IA partagé). Bug d'événement menu corrigé :
  FreeSimpleGUI renvoie `"Texte::clé"`, normalisé avant dispatch (les
  autres menus `::clé` étaient touchés aussi).
- **Export PCAPNG (09/12/2026)** : « Save Capture » écrit au format
  déduit de l'extension du fichier choisi (`.pcapng` par défaut,
  recommandé ; `.pcap` classique sinon) via `write_capture()` —
  aller-retour export→rejeu vérifié.
- **Interface restylée (09/12/2026)** : thème sombre type VS Code dans
  FreeSimpleGUI (fond `#121212` raccord logo, panneaux aplatis
  `#1a1a1a`, accent bleu, Segoe UI + Consolas, boutons accentués,
  graphe Matplotlib assorti) — mêmes clés d'éléments et même
  comportement, vérifié par capture et intégration. Menu File câblé :
  Open = rejeu PCAP, Save = sauvegarde (partagée avec le bouton),
  Properties = fenêtre d'état de session (aucun handler avant).
- **Rendu de la table borné (11/12/2026)** : l'ancienne note « widget
  virtuel : sans coût par ligne » était fausse — un `ttk.Treeview`
  reconstruit en O(lignes) coûtait 92–137 ms par rafraîchissement, soit
  ~50 % d'un cœur à 4 Hz en capture soutenue. Affichage plafonné à
  2 000 lignes et reconstruit au plus 1×/s (`TABLE_REFRESH_S`) : ~7,5 %
  d'un cœur, une saccade par seconde au lieu de quatre. Le clic « détail »
  indexe `rendered_packets` (image réellement affichée), l'export et le
  stockage (20 000 paquets) restent complets. Mesuré, pas supposé.
- Interface par défaut sécurisée (plus d'`IndexError` sur `ifaces[1]`),
  chemins du logo/icône/PCAP absolus (fonctionne quel que soit le CWD).

### ✅ Dette technique (D1 → D10 : tout est résolu)

| # | Élément | Risque | Effort |
|---|---------|--------|--------|
| ✅ D1 | ~~Webhook Discord en clair~~ → `OKAMI_WEBHOOK_URL` prioritaire, `okami.conf` retiré de git, `okami.conf.example` versionné | Résolu (régénération côté Discord à confirmer) | Faible |
| ✅ D2 | ~~`xgboost` absent~~ → installé (3.4.1), `okami/model/xgboost_model.pkl` chargé | Résolu | Faible |
| ✅ D3 | ~~Notebook d'entraînement gitignoré~~ → `nsl-kdd/traning.ipynb` versionné (jeu de données ~65 Mo toujours ignoré) | Résolu | Faible |
| ✅ D4 | ~~Fichiers morts~~ → `main.py`, `logs.py`, `test.py`, `test3.py`, `trash.py` supprimés | Résolu | Faible |
| ✅ D5 | ~~`__pycache__/*.pyc` versionnés~~ → désindexés + `.gitignore` | Résolu | Faible |
| ✅ D6 | ~~`PySimpleGUI==5.0.6` (licence commerciale)~~ → migration **FreeSimpleGUI** (LGPL) effectuée | Résolu | Moyen |
| ✅ D7 | ~~`scapy==2.6.0rc1` : release candidate~~ → **2.6.1 stable** (lot 9) | Résolu | Faible |
| ✅ D8 | ~~Paquet `discordwebhook` en doublon~~ → désinstallé (seul `discord-webhook` reste) | Résolu | Faible |
| ✅ D9 | ~~Logique métier mélangée à la GUI (tout dans `okami.py`)~~ → package `okami/` (lot 5) : détection pure dans `okami/detection/`, interface isolée dans `okami/ui/app.py` | Résolu | Élevé |
| ✅ D10 | ~~Aucun test, aucun CI, README minimal~~ → 137 tests pytest, CI GitHub Actions (ruff + mypy + pytest), README complet (lots 5 et 9) | Résolu | Moyen |

---

## 2. Évolutions proposées

### Lot 3 — Intelligence artificielle ✅ *(fait le 07/12/2026, inférence en temps réel)*

C'est **le** lot qui rend le « propulsé par IA » du README vrai aujourd'hui.
`xgboost_model.py` charge le modèle… mais rien ne l'appelait.

**Architecture livrée : `ml.py`** (au racine et non `okami/ml.py` : un package
`okami/` entrerait en conflit avec `okami.py` — à renommer dans le lot 5)

```
paquets → suivi de flux (5-tuple) → 15 features NSL-KDD → XGBoost → (label, proba)
                ↑ fenêtres « same host / same service » de 2 s
```

1. ✅ `xgboost` installé (D2) ; les deux pickles se chargent.
2. ✅ **Extraction des 15 features réelles du modèle** (et non 41) :
   identifiées dans le notebook (`duration`, `protocol_type`, `service`,
   `flag`, `src_bytes`, `dst_bytes`, `wrong_fragment`, `hot`, `logged_in`,
   `num_compromised`, `count`, `srv_count`, `serror_rate`, `srv_serror_rate`,
   `rerror_rate`), encodages LabelEncoder reproduits à l'identique
   (vérifiés contre `KDDTrain+.txt`), port → service, drapeaux TCP →
   classes NSL-KDD (SF/S0/REJ/RSTO), fenêtre glissante de 2 s.
3. ✅ **Inférence par flux, tous les N paquets** (`check_packets = 50`),
   mémoire bornée (10 000 flux, FIFO), une alerte par flux.
4. ✅ **Panneau « MENACES IA (XGBoost) »** dans l'interface + entrée dans
   la barre d'état (flux suivis, détections).
5. ✅ **Alerte Discord distincte** (embed orange « Alerte IA — XGBoost »
   avec probabilité, destination, service), séparée de l'alerte « règle ».
6. ✅ **Config** : section `[ML]` (`enabled`, `threshold = 0.85`,
   `check_packets`, `min_packets`, `alert`).
7. ✅ **Évaluation sur `KDDTest+`** : `evaluate_kddtest.py` rejoue le
   pipeline exact de production (15 features, maps d'encodage de
   `ml.py`, `model/standard_scaler.pkl`) sur les 22 544 connexions du
   jeu de test — **accuracy 0,866 · précision 0,852 · rappel 0,927 ·
   F1 0,888 · ROC AUC 0,931**, avec rappel par famille d'attaque.
   ✅ **Courbe PR + réentraînement reproductible** : `training/train.py`
   (pipeline identique au notebook, `training/nslkdd.py` partagé avec
   `fit_scaler.py` et `evaluate_kddtest.py`) écrit
   `docs/pr_curve.png` (AP mesurée 0,974 sur le modèle réentraîné).
   Attention : réentraîner avec le xgboost actuel ne redonne pas le
   modèle versionné à l'identique (KDDTest+ : AUC 0,972 mais rappel
   0,685 au seuil 0,5, contre 0,927 livré) — `--install` non appliqué.

> ⚠️ **Point d'attention** : un modèle entraîné sur NSL-KDD appliqué à du
> trafic réel produit souvent du faux positif. → Livré en **mode
> observation par défaut** (`alert = false` : affichage sans envoi Discord),
> à basculer en `alert = true` une fois le modèle validé.

---

### Lot 4 — Sécurité et secrets ✅ *(fait le 07/12/2026, ~1 h)*

1. **Régénérer le webhook Discord** : il est dans l'historique git, il est
   perdu même après modification du fichier.
   → ✅ le webhook local a changé (à confirmer côté Discord : l'ancien
   `1304604530264244234` doit être **supprimé** dans les paramètres du
   serveur).
2. ✅ `okami.conf.example` versionné (sans secret), `okami.conf` **ignoré**
   et retiré de l'index (il reste en local).
3. ✅ Priorité de lecture : variable d'environnement `OKAMI_WEBHOOK_URL`
   > `okami.conf` (la source utilisée est affichée au démarrage).
4. ✅ Doublon `discordwebhook` supprimé (D8) — seul `discord-webhook` reste.
5. ✅ Droits insuffisants → message clair « relancez Ōkami en
   administrateur » (Npcap l'exige), à l'absence d'interface comme à
   l'erreur de sniff.

---

### Lot 5 — Architecture et qualité ✅ *(fait le 07/12/2026)*

- ✅ Découpé en package : `okami/core` (capture, état), `okami/detection`
  (règles), `okami/ml`, `okami/ui` (FreeSimpleGUI), `okami/alerting` —
  `okami.py` réduit à un lanceur de 20 lignes. *(`okami/ml.py` au lieu de
  `okami/ml/` : un sous-module suffit.)*
- ✅ La logique métier est importable **sans ouvrir de fenêtre** → `pytest`
  (`tests/`, 35 tests, 5 s).
- ✅ Tests ciblés : détection SYN/FIN/NULL/XMAS sur paquets synthétiques,
  bornage mémoire (`PacketStore`, `MAX_FLOWS`), lecture de config,
  extraction des 15 features et inférence.
- ✅ CI GitHub Actions (`.github/workflows/ci.yml`) : `ruff` + `mypy` +
  `pytest` à chaque push/PR. Outillage local : `pyproject.toml`,
  `requirements-dev.txt`.
- ✅ Fichiers morts (D4) : `xgboost_model.py` supprimé (rien ne l'importait,
  `okami/ml.py` charge les pickles lui-même).
- ✅ README réécrit : installation (Npcap, venv, config), capture d'écran
  (`docs/screenshot.png`), architecture, tests, CI, avertissement IA.
- ✅ GIF de démonstration : enregistré par l'utilisateur et intégré au
  README (`docs/demo.gif`, 35 s, capture en temps réel).

---

### Lot 6 — Détection élargie

- ✅ **Scan UDP** et **balayage ICMP** (ping sweep) : `okami/detection/recon.py`
  (comptage de *cibles distinctes* par source dans la fenêtre glissante).
- ✅ **Floods** : SYN flood, UDP flood, ICMP flood — détection par *taux* de
  paquets/s sur une fenêtre courte (`flood_window`), `okami/detection/floods.py`.
- ✅ **Découverte d'hôte** : arping (ARP who-has) et probes **port 0**.
- ✅ **Désynchronisation TCP** : drapeaux interdits par la RFC 793
  (SYN+FIN, SYN+RST, FIN+RST, tous les drapeaux) + ACK hors connexion
  jamais vue s'ouvrir — `okami/detection/desync.py`.
- ✅ **Règles configurables** : section `[Rules]` de `okami.conf` →
  `RuleSet` (`okami/detection/rules.py`) injecté dans chaque détecteur ;
  plus de constantes en dur, seuils testables par jeu maison.
- ✅ **Score d'attaquant** : `AttackerScore` corrèle toutes les alertes par
  IP sur `score_window` (10 min) — menu **Outils → Top des sources
  suspectes** + top affiché dans la barre d'état.
- ✅ Tests : 72 tests pytest (scans, recon, floods, desync, score, config,
  ML) — `ruff` et `mypy` nuls, intégration 51/51.
- ✅ **Mode actif encadré (09/12/2026)** : bannissement automatique de l'IP
  via `netsh advfirewall` / `iptables` — `okami/core/ban.py`, section
  `[Ban]`. **Simulation par défaut** (`mode = simulate` : décisions
  auditées dans le journal et SQLite, pare-feu intact), déclencheur
  combiné score d'alertes + corroboration IA (ou rafale massive), liste
  blanche IP/CIDR configurable, durée limitée avec déblocage automatique.
  Le mode `active` n'est jamais l'implicite (faute de frappe → simulation).

---

### Lot 7 — Restitution et persistance

- ✅ **Base SQLite** des alertes : `okami/storage/alerts.py` (`AlertStore`,
  WAL, verrou interne, écriture depuis la thread de capture), historique
  horodaté, requêtes (`count`, `top_sources`, `top_kinds`, `count_day`) et
  **exports CSV/JSON** (menu Outils). Rétention `retention_days` purgée
  horaire.
- ✅ **Rapport quotidien** : `report_hour` dans `[Storage]` → synthèse
  Discord **+ autres canaux** (alertes, top IP, top protocole), envoyée une
  fois par jour ; « Rapport quotidien maintenant » en manuel.
- ✅ **Tableau de bord** : menu **Outils → Tableau de bord** — débit
  (paquets/s), uptime, protocoles, top des sources, alertes (dont IA).
- ✅ **Notifications multiples** : Discord + **Telegram / Slack / e-mail**
  (`okami/alerting/channels.py`, section `[Notify]`) — thread dédiée, file
  bornée, un canal en panne n'arrête pas les autres.
- ✅ **Rotation des PCAP** : `okami/core/pcap_writer.py` écrit en continu
  sur disque (fichiers de `max_mb`, 100 Mo par défaut) dans une thread
  dédiée à file bornée → capture illimitée sans croissance mémoire
  (section `[Pcap]`, désactivée par défaut).
- ✅ Tests : 103 tests pytest, `ruff` + `mypy` nuls, intégration 63/63.

---

### Lot 8 — Performances et robustesse

- ✅ **Listbox → widget virtuel** : `sg.Table` (ttk.Treeview) pour les
  paquets, mise à jour seulement quand un paquet arrive, 5 000 lignes
  affichées sans reconstruction complète.
- ✅ **Échantillonnage automatique** : `sample_threshold_pps` (5 000/s) →
  un paquet sur 2/4/8 écarté de la détection et de l'affichage (tout
  reste compté), pas calculé par `sample_step`.
- ✅ **Capture multi-interfaces** : une thread par interface dans
  `Sniffer` (« Toutes les interfaces »), IPs locales de chaque interface
  exclues, interface en échec isolée sans arrêter les autres.
- ✅ **Watchdog** : `Sniffer.check()` relance une thread morte sans
  prévenir (contrôle toutes les `watchdog_interval` s, journalisé).
- ✅ **Mesures** : `okami/core/metrics.py` — µs/paquet (moyenne, moyenne
  mobile, max), débit, mémoire résidente, paquets échantillonnés →
  barre d'état + section « Performances » du tableau de bord.
- ✅ Tests : 122 tests pytest, `ruff` + `mypy` nuls, intégration 70/70.

---

### Lot 9 — Packaging et distribution

- ✅ **`pyproject.toml` complet** : métadonnées, dépendances, build
  setuptools et point d'entrée **`okami`** en `gui-scripts` (sans console
  noire ; `okami/cli.py` affiche une boîte d'erreur si le démarrage
  échoue) → `pip install .` / `pipx install .`.
- ✅ **Ressources embarquées** : `model/` et `assets/` déplacés dans le
  package (`okami/model/`, `okami/assets/`, `package-data`) — une seule
  règle de chemin (`config.PACKAGE_DIR`) pour la source, pip et l'exé.
- ✅ **Exécutable autonome** : `python build_exe.py` → `dist/Okami/Okami.exe`
  (PyInstaller fenêtré, onedir ; modèle + assets + icône + chaîne IA
  `xgboost`/`sklearn` collectés explicitement).
- ✅ Licence PySimpleGUI 5 (D6) → **FreeSimpleGUI** (faite au lot 5).
- ✅ **Scapy en version stable** (D7) : `2.6.0rc1` → **2.6.1**, avec
  imports de couches explicites (`scapy.layers.inet`/`l2`) compatibles
  `py.typed` (mypy reste à 0).
- ✅ **Documentation** : README (3 modes d'installation, recherche de
  `OKAMI_CONF`, arborescence mise à jour, section « Contribuer »,
  capture d'écran `docs/screenshot.png`) + `okami.conf` absent signalé
  dans le panneau de log.
- ✅ Tests : 131 tests pytest (packaging inclus), `ruff` + `mypy` nuls,
  intégration 70/70 ; `pip install .` et l'exécutable testés en réel.

---

## 3. Ordre de travail suggéré

| Priorité | Lot | Pourquoi |
|---|---|---|
| ✅ 1 | **4 — Sécurité** | Fait le 07/12/2026 |
| ✅ 2 | **3 — IA** | Fait le 07/12/2026 (évaluation KDDTest+ faite le 08/12/2026) |
| ✅ 3 | **5 — Architecture + tests** | Fait le 07/12/2026 |
| ✅ 4 | **6 — Détection élargie** | Fait le 07/12/2026 |
| ✅ 5 | **7 — Persistance / rapports** | Fait le 08/12/2026 |
| ✅ 6 | **8 — Performances** | Fait le 08/12/2026 |
| ✅ 7 | **9 — Packaging** | Fait le 08/12/2026 |

**Dette** : ~~D2 (installer `xgboost`)~~ ✅, ~~D4 (fichiers morts)~~ ✅,
~~D5 (pyc)~~ ✅, ~~D3 (versionner le notebook d'entraînement)~~ ✅ (les jeux
de données restent hors git), ~~D9 (métier vs GUI)~~ ✅, ~~D10 (tests, CI,
README)~~ ✅. **Aucune dette restante.**

**Ouvert** : rien — GIF de démonstration intégré (`docs/demo.gif`,
enregistré par l'utilisateur). Le reste du lot 3 (évaluation KDDTest+,
courbe PR, `training/train.py`) et le mode bannissement actif encadré
(lot 6) sont terminés.

---

## 4. Cœur Rust — fondations et suites

### Pourquoi Rust, pas Qt

La question de départ était « Qt ou Rust pour la performance ? ». Mesure
faite : le pipeline Python coûte ~430 µs/paquet (~2 300 p/s), dont 63 µs de
résumé, 101 µs de détecteurs et 30 µs pour `ml.observe` ; `ml.infer` est
négligeable. Le toolkit graphique n'est pas le goulot — Qt n'aurait amélioré
que l'UX, pas le débit. La table de paquets, elle, coûtait 92-137 ms par
reconstruction ; c'est un problème de rendu, réglé côté FreeSimpleGUI (2 000
lignes, 1 Hz, ~7,5 % d'un cœur).

Rust est donc retenu comme **cœur hybride** : capture et détection en natif,
interface, IA et base en Python. Pas de réécriture complète.

### Phase 1 — faite (21/12/2026)

- ✅ Crate `core-rs/` (`okami-core`), **zéro dépendance externe**,
  compilable et testable hors ligne ; licence MIT.
- ✅ Lecteurs `.pcap` et `.pcapng` en streaming : magic little/big-endian,
  résolution micro/nanoseconde, `if_tsresol`, blocs SHB/IDB/EPB/SPB.
- ✅ Dissection Ethernet, VLAN/QinQ, IPv4, IPv6, TCP, UDP, ICMP, ARP ;
  captures tronquées comptées sans panique.
- ✅ Les treize règles Python dans le même ordre (scan → reconnaissance →
  rafales → désynchronisation), mêmes seuils par défaut, mêmes messages,
  exclusion des sources locales et grâce ACK de 30 s.
- ✅ CLI `--pcap`, `--jsonl`, `--local`, surcharges de seuils ; `--iface`
  et `--list-ifaces` sont ajoutés avec la feature `live` (phase 2).
- ✅ 35 tests (unitaires, captures pcap/pcapng, CLI de bout en bout),
  `cargo fmt`, `clippy -D warnings`, build release.
- ✅ **Mesure** : 1 000 000 de paquets (70 Mo, capture synthétique d'une
  même source) traités en **0,85 s**, soit ~1,2 M paquets/s, contre
  ~2 300 p/s pour le pipeline Python mesuré. Le cas a aussi révélé un
  O(n²) par source dans le compteur de scans (présent côté Python) :
  corrigé en compteurs O(1) amorti, avec files horodatées pour l'expiration.

### Phase 2 — capture live (21/12/2026, en grande partie faite)

- ✅ Backend Npcap (Windows) / libpcap (Unix) **chargé dynamiquement**
  (`LoadLibraryExW`/`dlopen`) derrière la feature `live`, sans crate externe
  ni dépendance de build. Sous Windows, chargement prioritaire de
  `System32\Npcap\wpcap.dll` (mode natif), repli sur `wpcap.dll` (mode
  compatible WinPcap) : l'inverse tombait sur un vieux WinPcap 4.1 qui ne
  voyait aucun adaptateur.
- ✅ Énumération des interfaces (`--list-ifaces`), filtre BPF compilé et
  posé, mode promiscuous optionnel (`--promisc`).
- ✅ Lecture par lots (`pcap_dispatch`, 64 paquets, timeout 200 ms) sur le
  tampon noyau du pilote, sans busy-wait.
- ✅ Arrêt propre (Ctrl+C / SIGINT/SIGTERM, `--count N`) et compteurs de
  perte du pilote (`received`, `dropped`) ajoutés au résumé JSONL et texte.
- ✅ Validé sur loopback Npcap : 17 interfaces listées, filtre BPF
  `udp portrange`, scan UDP détecté et alerté en JSONL ; chemin Unix
  (`libpcap`) compilé pour `x86_64-unknown-linux-gnu` (pas exécuté ici).
- [ ] Validation sur une carte physique et comparaison d'alertes avec la
  capture Scapy sur le même trafic.

### Phase 3 — intégration à Ōkami (en cours)

- ✅ Lecture d'`okami.conf` section `[Rules]` côté Rust, partagée avec
  Python : mêmes clés, mêmes bornes et replis sur valeur illisible ;
  `--conf <fichier>` (strict) et `$OKAMI_CONF` (repli sur les défauts si
  absent) ; les surcharges CLI priment sur le fichier.
- ✅ Pont Python choisi en **sous-processus JSONL** plutôt qu'en PyO3 :
  `okami/core/rust_core.py` (`run_pcap`, `replay_pcap`, recherche du binaire
  via `OKAMI_CORE_BIN` puis `core-rs/target` puis `PATH`), branché dans
  `replay_pcap.py --engine auto|rust|python` avec repli sur
  `replay_packets` si le binaire manque. Le résumé Rust porte
  `first_at`/`last_at` pour recalculer durée et score côté Python.
- ✅ Comparaison Python/Rust sur un corpus synthétique couvrant les treize
  règles et les sources locales (`compare_cores.py`, `tests/test_rust_core.py`) :
  types, sources, destinations, horodatages et messages identiques (les
  horodatages sont normalisés, Python en heure locale et Rust en UTC).
- ✅ Pont live en streaming : `LiveSession` / `stream_live` /
  `list_interfaces` dans `okami/core/rust_core.py` (alertes au fil de l'eau
  via callback, arrêt propre Ctrl+Break/SIGINT avec forçage après 5 s),
  validé sur loopback Npcap (scan UDP détecté, compteurs `received`/`dropped`
  dans le résumé).
- ✅ Rejeu de l'interface graphique basculé sur `replay_file` : cœur Rust si
  compilé et si l'IA n'est pas active, sinon repli Python ; journal
  « Rejeu PCAP terminé (cœur Rust|Python) ».
- [ ] Table de flux exposée pour les 15 caractéristiques NSL-KDD (l'IA
  reste sur le moteur Python).
- [ ] Capture live de l'interface graphique basculée sur le cœur Rust
  (Sniffer Scapy → pont live), en gardant l'IA Python.
- [ ] Validation croisée sur des captures réelles.

### Phase 4 — distribution

- ✅ CI matrice Rust (Ubuntu : `fmt`, `clippy` toutes features, tests par
  défaut et avec `live`) ajoutée à `.github/workflows/ci.yml`.
- [ ] Roue Python via `maturin`, binaires précompilés Windows/Linux.
- [ ] Mesure de non-régression automatisée.
- [ ] Déploiement documenté sans toolchain Rust.

Le détail de l'architecture, du schéma JSONL et des limites se trouve dans
[`core-rs/README.md`](core-rs/README.md).
