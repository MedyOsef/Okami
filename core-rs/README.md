# okami-core — cœur de capture et de détection

Crate Rust d'Ōkami : lecture de captures, dissection des paquets et règles de
détection, sans dépendance externe. Il sert de banc d'essai pour sortir le
traitement du trafic du runtime Python, sans toucher à l'interface ni au
modèle IA, qui restent côté Python.

**État : fondations (phase 1).** Le crate lit `.pcap` et `.pcapng`, applique
les mêmes règles que `okami/detection/`, et produit des alertes en texte ou
en JSONL. La capture live n'est pas branchée : `--iface` répond explicitement
que la phase 2 n'est pas faite.

## Construire et tester

```powershell
cd core-rs
cargo build --release
cargo test
cargo clippy --all-targets -- -D warnings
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
```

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
{"type":"summary","packets":25,"bytes":1350,"alerts":1,"malformed":0,"seconds":0.240,"pps":104.2,"tcp":25,"udp":0,"icmp":0,"arp":0,"other":0,"ipv4":25,"ipv6":0}
```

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
| `--iface <nom>` | Capture live — refusée en phase 1 |
| `--jsonl` | Sortie NDJSON |
| `--local <ip>` | Source à ne jamais signaler (répétable) |
| `--window <s>` | Fenêtre glissante des scans (20) |
| `--syn-threshold <n>` | SYN pour un scan SYN (20) |
| `--ack-threshold <n>` | ACK pour « hors connexion » (10) |
| `--syn-flood-rate <n>` | SYN/s pour une rafale (100) |
| `--grace <s>` | Grâce ACK après démarrage (30) |
| `--bpf <filtre>` | Réservé à la capture live |

Les autres seuils (`fin`, `null`, `xmas`, `udp`, `icmp`, `arp`, `port0`,
`udp_flood`, `icmp_flood`, purge) ont les valeurs par défaut du `RuleSet`
Python. La lecture d'`okami.conf` viendra avec l'intégration.

## Architecture

```text
src/
├── lib.rs          API publique : Core, process_record, run_pcap_file, run_reader
├── main.rs         CLI (arguments, sortie texte/JSONL)
├── packet.rs       dissection Ethernet / VLAN / IPv4 / IPv6 / TCP / UDP / ICMP / ARP
├── pcapfile.rs     lecteurs .pcap et .pcapng en streaming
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

- **Pas de capture live.** `--iface` et `--bpf` sont réservés à la phase 2.
- **Pas de lecture d'`okami.conf`.** Les seuils non exposés en CLI gardent
  les valeurs par défaut.
- **Extensions IPv6 non parcourues.** Les en-têtes d'extension (Hop-by-Hop,
  Routing, Fragment) ne sont pas déroulés : TCP/UDP/ICMP doivent suivre
  directement l'en-tête IPv6.
- **PCAPNG multi-sections à endianness mixte refusé.** Une seule endianness
  par fichier ; les sections à résolution différente (`if_tsresol`) sont
  gérées.
- **Pas encore de pont Python.** L'intégration (PyO3 ou sous-processus
  JSONL) est prévue en phase 3.

## Roadmap

### Phase 1 — fondations (faite)

- [x] Crate sans dépendance, compilation hors ligne
- [x] Lecteurs `.pcap` et `.pcapng` (micro/nanosecondes, `if_tsresol`)
- [x] Dissection Ethernet, VLAN/QinQ, IPv4, IPv6, TCP, UDP, ICMP, ARP
- [x] Les treize règles Python, mêmes seuils et mêmes messages
- [x] Exclusion des sources locales et délai de grâce ACK
- [x] Compteurs de fenêtre O(1) amorti, table de flux bornée
- [x] CLI texte et JSONL, 35 tests, `clippy -D warnings`

### Phase 2 — capture live

- [ ] Backend Npcap (Windows) et libpcap (Linux/macOS), derrière une feature
      `live` pour que le crate reste sans dépendance par défaut
- [ ] Énumération des interfaces et filtre BPF
- [ ] Lecture en anneau avec lots, arrêt propre (Ctrl+C, signal)
- [ ] Compteurs de perte (paquets vus par le pilote / traités)
- [ ] Mêmes seuils que la phase 1, validés sur trafic réel

### Phase 3 — intégration à Ōkami

- [ ] Lecture d'`okami.conf` (section `[Rules]`) partagée avec Python
- [ ] Pont PyO3 (module `okami_core`) ou sous-processus JSONL, au choix
      selon le coût d'empaquetage
- [ ] Table de flux exposée pour les caractéristiques NSL-KDD
- [ ] Bascule de l'interface Python vers le cœur Rust, avec repli Python
      si le module natif manque
- [ ] Comparaison des alertes Python/Rust sur un corpus de captures

### Phase 4 — distribution

- [ ] Roue Python (`maturin`) et binaires précompilés Windows/Linux
- [ ] CI matrice (tests, `clippy`, `fmt`) et mesure de non-régression
- [ ] Documentation de déploiement sans toolchain Rust

## Licence

MIT, comme le reste d'Ōkami (voir `../LICENSE`).
