# okami-core — cœur de capture et de détection

Crate Rust d'Ōkami : lecture de captures, dissection des paquets et règles de
détection, sans dépendance externe. Il sert de banc d'essai pour sortir le
traitement du trafic du runtime Python, sans toucher à l'interface ni au
modèle IA, qui restent côté Python.

**État : fondations, capture live et intégration Python (phases 1 à 3).**
Le crate lit `.pcap` et `.pcapng`, applique les mêmes règles que
`okami/detection/`, lit la section `[Rules]` d'`okami.conf` et produit des
alertes en texte ou en JSONL. Avec la feature `live`, il capture aussi
directement sur une interface (Npcap sous Windows, libpcap sous Unix),
chargés dynamiquement : toujours aucun crate externe. Côté Python,
`okami/core/rust_core.py` pilote le binaire en sous-processus JSONL (avec
repli sur `replay_packets` s'il manque), en rejeu comme en live en streaming
(`LiveSession`, `stream_live`, `list_interfaces`) ; le rejeu de l'interface
graphique passe par `replay_file` (cœur Rust si compilé et sans IA active,
sinon moteur Python) et `compare_cores.py` valide les deux moteurs sur une
même capture.

## Construire et tester

```powershell
cd core-rs
cargo build --release                        # analyse de fichiers uniquement
cargo build --release --features live        # + capture live
cargo test
cargo test --features live
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --check
```

Aucune dépendance à télécharger : le crate compile hors ligne. Sous Windows,
le toolchain MSVC demande les bibliothèques C++ desktop ; si elles manquent,
le toolchain GNU de rustup suffit :

```powershell
rustup toolchain install stable-x86_64-pc-windows-gnu --profile minimal
cargo +stable-x86_64-pc-windows-gnu test
```

## Utilisation

```text
okami-core --pcap capture.pcapng
okami-core --pcap capture.pcap --jsonl
okami-core --pcap capture.pcap --local 192.168.1.10 --syn-threshold 30
okami-core --pcap capture.pcap --conf okami.conf --jsonl
okami-core --pcap capture.pcap --limit 1000 --jsonl

# Capture live (binaire construit avec --features live)
okami-core --list-ifaces
okami-core --iface "Ethernet" --bpf "tcp port 80" --jsonl
okami-core --iface '\Device\NPF_Loopback' --count 100
```

Sans `--conf`, la variable `OKAMI_CONF` (si définie et si le fichier existe)
est lue ; sinon les seuils par défaut du `RuleSet` Python s'appliquent. Les
options de seuil passées en CLI (`--window`, `--syn-threshold`, …) priment
sur le fichier, quel que soit l'ordre des arguments.

Sous Windows, le chargeur essaie d'abord `System32\Npcap\wpcap.dll` (mode
natif de Npcap), puis `wpcap.dll` (mode compatible WinPcap). Le motif :
quand Npcap n'est pas en mode compatible, le `wpcap.dll` de System32 peut
être un vieux WinPcap qui ne voit plus les adaptateurs. Sous Unix, le
chargeur essaie `libpcap.so.1`, `libpcap.so` puis `libpcap.dylib`.

En live, `Ctrl+C` (ou SIGINT/SIGTERM) termine la capture et imprime le
résumé ; `--count N` s'arrête après N paquets (utile pour une démo ou un
test). Le résumé ajoute les compteurs du pilote : `"received":N` (paquets
remis par Npcap/libpcap) et `"dropped":N` (perdus faute de lecture à temps).

Sortie par défaut : une ligne par alerte, puis un résumé.

```text
2026-12-11 14:40:00 UTC  [ALERTE] Scan SYN détecté de 203.0.113.7 et signalé 2026-12-11 14:40:00 UTC

25 paquets (1350 octets) en 0.24 s — 104 p/s
TCP 25 · UDP 0 · ICMP 0 · ARP 0 · autres 0
IPv4 25 · IPv6 0 · malformés 0 · alertes 1
```

`--jsonl` produit un objet par ligne : les alertes, puis le résumé.

```json
{"type":"alert","ts":1797000000.000000,"kind":"scan_syn","src":"203.0.113.7","dst":"10.0.0.9","message":"[ALERTE] Scan SYN détecté de 203.0.113.7 et signalé 2026-12-11 14:40:00 UTC"}
{"type":"summary","packets":25,"bytes":1350,"alerts":1,"malformed":0,"seconds":0.240,"pps":104.2,"tcp":25,"udp":0,"icmp":0,"arp":0,"other":0,"ipv4":25,"ipv6":0,"first_at":1797000000.000000,"last_at":1797000000.240000}
```

Quand la capture contient des paquets, le résumé porte aussi `first_at` et
`last_at` (horodatages PCAP du premier et du dernier paquet), utilisés par
le pont Python pour recalculer la durée et le score des sources.

Les horodatages sont en **UTC** : le crate n'embarque pas de base de fuseaux
horaire. L'interface Python, qui a `datetime`, les localise à l'affichage.

### Types d'alerte

`kind` est stable et destiné à la machine ; `message` reprend le format
français de la version Python.

| `kind` | Règle |
|---|---|
| `scan_syn`, `scan_fin`, `scan_null`, `scan_xmas` | Scans TCP par drapeaux |
| `udp_scan` | Ports de destination distincts |
| `icmp_sweep` | Hôtes distincts en écho-request |
| `arp_recon` | Cibles ARP « who-has » distinctes |
| `port0` | Probes vers le port 0 |
| `syn_flood`, `udp_flood`, `icmp_flood` | Rafales par taux sur une fenêtre courte |
| `desync_flags` | Drapeaux TCP interdits (RFC 793) |
| `desync_ack` | ACK sans connexion ouverte |

### Options

| Option | Effet |
|---|---|
| `--pcap <fichier>` | Capture `.pcap` ou `.pcapng` |
| `--iface <nom>` | Capture live (feature `live`) |
| `--list-ifaces` | Liste les interfaces capturables (feature `live`) |
| `--promisc` | Mode promiscuous en live (désactivé par défaut) |
| `--count <n>` | Arrêt de la capture live après n paquets |
| `--bpf <filtre>` | Filtre BPF de la capture live |
| `--conf <fichier>` | `okami.conf` à lire (section `[Rules]`), strict : absent = erreur |
| `--limit <n>` | N'analyse que les n premiers paquets d'un fichier |
| `--jsonl` | Sortie NDJSON |
| `--local <ip>` | Source à ne jamais signaler (répétable) |
| `--window <s>` | Fenêtre glissante des scans (20) |
| `--syn-threshold <n>` | SYN pour un scan SYN (20) |
| `--ack-threshold <n>` | ACK pour « hors connexion » (10) |
| `--syn-flood-rate <n>` | SYN/s pour une rafale (100) |
| `--grace <s>` | Grâce ACK après démarrage (30) |

Les autres seuils (`fin`, `null`, `xmas`, `udp`, `icmp`, `arp`, `port0`,
`udp_flood`, `icmp_flood`, purge) viennent d'`okami.conf` section `[Rules]`
ou, à défaut, des valeurs par défaut du `RuleSet` Python. Le parseur INI est
minimal (pas de valeurs multi-lignes ni d'interpolation) ; les bornes et les
replis sur valeur illisible reproduisent `okami/config.py`. La clé
`max_flows` (20 000) est une extension Rust absente d'`okami.conf.example`.

## Architecture

```text
src/
├── lib.rs          API publique : Core, process_record, run_pcap_file, run_reader
├── main.rs         CLI (arguments, sortie texte/JSONL)
├── packet.rs       dissection Ethernet / VLAN / IPv4 / IPv6 / TCP / UDP / ICMP / ARP
├── pcapfile.rs     lecteurs .pcap et .pcapng en streaming
├── live.rs         capture live Npcap/libpcap chargée dynamiquement (feature `live`)
├── config.rs       seuils (miroir de okami.conf [Rules])
├── stats.rs        compteurs et résumé
├── flows.rs        table de flux bidirectionnelle bornée
├── util.rs         temps UTC, échappement JSON
└── detect/
    ├── scan.rs     SYN / FIN / NULL / XMAS
    ├── recon.rs    UDP / ICMP / ARP / port 0
    ├── flood.rs    SYN / UDP / ICMP par taux
    └── desync.rs   drapeaux invalides, ACK hors connexion
```

`Engine::process` applique les détecteurs dans l'ordre Python
(scan → reconnaissance → rafales → désynchronisation), puis met à jour la
table de flux. Les paquets malformés sont comptés et n'entrent dans aucune
règle.

Deux écarts assumés avec le Python, tous deux sur le coût :

- **Compteurs de fenêtre en O(1) amorti.** La version Python re-filtre la
  liste complète des tentatives à chaque paquet, soit O(n²) par source. Un
  million de SYN d'une même source figeait le cœur. Les files horodatées et
  les compteurs par type donnent le même résultat sans ce coût.
- **Table de flux bornée.** Les flux sont évincés en FIFO au-delà de
  `max_flows` (20 000) : la mémoire reste plate sur une capture longue.

## Mesure

Capture synthétique de 1 000 000 de SYN d'une même source (70 Mo, une
seconde de temps de fichier), machine de développement :

```text
$ cargo build --release
$ okami-core --pcap bench.pcap --jsonl > /dev/null
0,85 s — lecture, dissection, quatre détecteurs, table de flux, résumé JSONL
```

Soit environ **1,2 million de paquets/s** sur ce cas, à comparer aux
~2 300 paquets/s mesurés sur le pipeline Python en trafic réel. Ce n'est pas
un banc reproductible : `benches/make_pcap.py` génère la capture, et le
chiffre varie avec le disque et la charge. Il montre surtout que le coût par
paquet ne dépend plus de la taille de la fenêtre.

## Limites connues

- **Capture live derrière une feature.** Sans `--features live`, `--iface`
  et `--list-ifaces` le disent et indiquent comment recompiler.
- **Live testé sur Windows/Npcap** (énumération, filtre BPF, capture loopback
  avec détection UDP et résumé `received`/`dropped`). Le chemin Unix
  (`dlopen` de libpcap) compile pour `x86_64-unknown-linux-gnu` mais n'a pas
  été exécuté sur une machine Linux/macOS dans cette passe.
- **Pont Python par sous-processus JSONL**, pas par PyO3 : pas d'extension
  native à compiler ni d'empaquetage par wheel, au prix d'un lancement de
  processus par fichier. `okami/core/rust_core.py` retrouve le binaire via
  `OKAMI_CORE_BIN`, `core-rs/target/{release,debug}/okami-core` ou le `PATH`,
  et l'appelant garde `replay_packets` en repli s'il manque. En live,
  `LiveSession`/`stream_live` délivrent les alertes au fil de l'eau via un
  callback (arrêt propre Ctrl+Break/SIGINT, forçage après 5 s).
- **Live de l'interface graphique pas encore basculé** : le rejeu GUI
  utilise le cœur Rust (`replay_file`), mais la capture live de l'app reste
  sur Scapy (l'IA Python a besoin de la table de flux à chaque paquet).
- **Table de flux non exposée** pour les 15 caractéristiques NSL-KDD : le
  pont transmet pour l'instant les alertes, pas les flux. L'IA reste sur le
  moteur Python.
- **Extensions IPv6 non parcourues.** Les en-têtes d'extension (Hop-by-Hop,
  Routing, Fragment) ne sont pas déroulés : TCP/UDP/ICMP doivent suivre
  directement l'en-tête IPv6.
- **PCAPNG multi-sections à endianness mixte refusé.** Une seule endianness
  par fichier ; les sections à résolution différente (`if_tsresol`) sont
  gérées.

## Roadmap

### Phase 1 — fondations (faite)

- [x] Crate sans dépendance, compilation hors ligne
- [x] Lecteurs `.pcap` et `.pcapng` (micro/nanosecondes, `if_tsresol`)
- [x] Dissection Ethernet, VLAN/QinQ, IPv4, IPv6, TCP, UDP, ICMP, ARP
- [x] Les treize règles Python, mêmes seuils et mêmes messages
- [x] Exclusion des sources locales et délai de grâce ACK
- [x] Compteurs de fenêtre O(1) amorti, table de flux bornée
- [x] CLI texte et JSONL, tests, `clippy -D warnings`

### Phase 2 — capture live

- [x] Backend Npcap (Windows) et libpcap (Unix) en chargement dynamique,
      derrière la feature `live` (aucune dépendance de build ni crate)
- [x] Énumération des interfaces (`--list-ifaces`) et filtre BPF
- [x] Lecture par lots (`pcap_dispatch`, 64 paquets, timeout 200 ms) sur
      le tampon noyau du pilote
- [x] Arrêt propre (Ctrl+C, SIGINT/SIGTERM, `--count`) et compteurs de
      perte (`received` / `dropped`) dans le résumé
- [x] Validé sur loopback Npcap : 17 interfaces listées, filtre BPF,
      scan UDP détecté en JSONL
- [ ] Validation sur une carte physique et comparaison d'alertes avec la
      capture Scapy (même trafic, mêmes fenêtres)

### Phase 3 — intégration à Ōkami

- [x] Lecture d'`okami.conf` (section `[Rules]`) partagée avec Python :
      mêmes clés, bornes et replis, `--conf` et `$OKAMI_CONF`
- [x] Pont Python par sous-processus JSONL (`okami/core/rust_core.py`),
      branché dans `replay_pcap.py --engine auto|rust|python` avec repli
      sur `replay_packets` ; pas de PyO3 retenu
- [ ] Table de flux exposée pour les caractéristiques NSL-KDD (l'IA reste
      sur le moteur Python)
- [x] Pont live en streaming (`LiveSession`, `stream_live`,
      `list_interfaces`) : alertes au fil de l'eau via callback, arrêt
      propre, validé sur loopback Npcap par `tests/test_rust_core.py`
- [x] Rejeu de l'interface graphique basculé sur `replay_file` (cœur Rust
      si compilé et sans IA active, sinon repli Python)
- [ ] Capture live de l'interface graphique basculée sur le cœur Rust
- [x] Comparaison des alertes Python/Rust sur un corpus synthétique
      couvrant les 13 règles (`compare_cores.py`, `tests/test_rust_core.py`) :
      types, sources, destinations, horodatages et messages identiques
- [ ] Validation croisée sur un corpus de captures réelles (même script)

### Phase 4 — distribution

- [x] CI matrice (tests, `clippy`, `fmt`) sur Ubuntu pour le crate
- [ ] Roue Python (`maturin`) et binaires précompilés Windows/Linux
- [ ] Mesure de non-régression automatisée
- [ ] Documentation de déploiement sans toolchain Rust

## Licence

MIT, comme le reste d'Ōkami (voir `../LICENSE`).
