//! `okami-core` — CLI de traitement d'une capture.
//!
//! ```text
//! okami-core --pcap capture.pcapng --jsonl
//! okami-core --pcap capture.pcap --local 192.168.1.10 --syn-threshold 30
//! okami-core --iface "Ethernet" --bpf "tcp port 80" --jsonl
//! ```
//!
//! Sortie par défaut : une ligne lisible par alerte + un résumé.
//! `--jsonl` : un objet JSON par alerte, puis un résumé JSON (même schéma
//! que celui prévu pour l'intégration Python).

use std::collections::HashSet;
use std::io::{BufWriter, Write};
use std::net::IpAddr;
use std::path::PathBuf;

use okami_core::{run_reader, Core, PcapReader, RuleConfig};

const HELP: &str = "\
okami-core — cœur de capture/détection d'Ōkami

USAGE
  okami-core --pcap <fichier> [options]
  okami-core --iface <nom> [options]    (feature `live`)
  okami-core --list-ifaces              (feature `live`)
  okami-core --help | --version

SOURCE
  --pcap <fichier>        Capture .pcap ou .pcapng à analyser
  --iface <nom>           Capture live (Npcap sous Windows, libpcap sous Unix)
  --list-ifaces           Liste les interfaces capturables
  --promisc               Mode promiscuous en live (désactivé par défaut)
  --count <n>             Arrêt de la capture live après n paquets
  --bpf <filtre>          Filtre BPF (ex. \"tcp port 80\", live uniquement)

OPTIONS
  --jsonl                 Sortie NDJSON (une alerte par ligne + résumé)
  --local <ip>            Adresse locale à ne jamais signaler (répétable)

SEUILS (défauts = okami.conf [Rules])
  --window <s>            Fenêtre glissante des scans (20)
  --syn-threshold <n>     SYN pour un scan SYN (20)
  --ack-threshold <n>     ACK pour « hors connexion » (10)
  --syn-flood-rate <n>    SYN/s pour une rafale (100)
  --grace <s>             Délai de grâce ACK après démarrage (30)

SORTIE
  kind : scan_syn, scan_fin, scan_null, scan_xmas, udp_scan, icmp_sweep,
         arp_recon, port0, syn_flood, udp_flood, icmp_flood,
         desync_flags, desync_ack
";

fn main() {
    match run() {
        Ok(()) => {}
        Err(message) => {
            eprintln!("okami-core : {message}");
            std::process::exit(2);
        }
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let mut pcap: Option<PathBuf> = None;
    let mut iface: Option<String> = None;
    let mut bpf = String::new();
    let mut jsonl = false;
    let mut list_ifaces = false;
    let mut promisc = false;
    let mut count: Option<u64> = None;
    let mut local: HashSet<IpAddr> = HashSet::new();
    let mut cfg = RuleConfig::default();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{HELP}");
                return Ok(());
            }
            "-V" | "--version" => {
                println!("okami-core {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--pcap" => pcap = Some(PathBuf::from(next_value(&mut args, "--pcap")?)),
            "--iface" => iface = Some(next_value(&mut args, "--iface")?),
            "--bpf" => bpf = next_value(&mut args, "--bpf")?,
            "--jsonl" => jsonl = true,
            "--list-ifaces" => list_ifaces = true,
            "--promisc" => promisc = true,
            "--count" => {
                let value = next_value(&mut args, "--count")?;
                let n: u64 = value
                    .parse()
                    .map_err(|_| format!("--count : entier invalide « {value} »"))?;
                if n == 0 {
                    return Err("--count doit être >= 1".to_string());
                }
                count = Some(n);
            }
            "--local" => {
                let value = next_value(&mut args, "--local")?;
                let ip: IpAddr = value
                    .parse()
                    .map_err(|_| format!("adresse IP invalide : {value}"))?;
                local.insert(ip);
            }
            "--window" => cfg.window = parse_f64(&next_value(&mut args, "--window")?, "--window")?,
            "--grace" => {
                cfg.desync_ack_grace = parse_f64(&next_value(&mut args, "--grace")?, "--grace")?
            }
            "--syn-threshold" => {
                cfg.syn_threshold = parse_usize(
                    &next_value(&mut args, "--syn-threshold")?,
                    "--syn-threshold",
                )?
            }
            "--ack-threshold" => {
                cfg.desync_ack_threshold = parse_usize(
                    &next_value(&mut args, "--ack-threshold")?,
                    "--ack-threshold",
                )?
            }
            "--syn-flood-rate" => {
                cfg.syn_flood_rate = parse_usize(
                    &next_value(&mut args, "--syn-flood-rate")?,
                    "--syn-flood-rate",
                )?
            }
            other => return Err(format!("option inconnue : {other}\n\n{HELP}")),
        }
    }

    cfg.validate()?;

    if list_ifaces {
        return print_interfaces();
    }
    if iface.is_some() && pcap.is_some() {
        return Err("choisissez une seule source : --pcap ou --iface".to_string());
    }
    if let Some(name) = iface {
        return run_live(&name, &bpf, cfg, local, jsonl, promisc, count);
    }
    let pcap = match pcap {
        Some(path) => path,
        None => {
            print!("{HELP}");
            return Err("aucune source : précisez --pcap <fichier> ou --iface <nom>".to_string());
        }
    };

    let mut reader =
        PcapReader::open(&pcap).map_err(|err| format!("{} : {err}", pcap.display()))?;
    let mut core = Core::new(cfg, local);

    let stdout = std::io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    run_reader(&mut reader, &mut core, |alert| {
        if jsonl {
            let _ = writeln!(out, "{}", alert.to_json());
        } else {
            let _ = writeln!(
                out,
                "{}  {}",
                okami_core::util::format_utc(alert.ts),
                alert.message
            );
        }
    })
    .map_err(|err| format!("{} : {err}", pcap.display()))?;
    let _ = out.flush();
    drop(out);

    if jsonl {
        println!("{}", core.stats.to_json());
    } else {
        println!("\n{}", core.stats.to_human());
    }
    Ok(())
}

fn print_interfaces() -> Result<(), String> {
    #[cfg(feature = "live")]
    {
        let interfaces = okami_core::live::list_interfaces().map_err(|err| err.to_string())?;
        for iface in interfaces {
            if iface.description.is_empty() {
                println!("{}", iface.name);
            } else {
                println!("{}\t{}", iface.name, iface.description);
            }
        }
        Ok(())
    }
    #[cfg(not(feature = "live"))]
    Err(
        "liste des interfaces indisponible : recompilez avec `cargo build --features live`"
            .to_string(),
    )
}

#[cfg(feature = "live")]
fn run_live(
    iface: &str,
    bpf: &str,
    cfg: RuleConfig,
    local: HashSet<IpAddr>,
    jsonl: bool,
    promisc: bool,
    max_packets: Option<u64>,
) -> Result<(), String> {
    use okami_core::live::{
        install_stop_handler, reset_stop, stop_requested, LiveCapture, LiveOptions,
    };
    use std::io::Write as _;

    reset_stop();
    install_stop_handler();
    let options = LiveOptions {
        promiscuous: promisc,
        ..LiveOptions::default()
    };
    let mut capture =
        LiveCapture::open(iface, bpf, &options).map_err(|err| format!("{iface} : {err}"))?;
    let mut core = Core::new(cfg, local);
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    eprintln!("okami-core : capture sur {iface} (Ctrl+C pour arrêter)");

    let mut batch = Vec::new();
    let mut seen: u64 = 0;
    while !stop_requested() {
        batch.clear();
        let n = capture
            .read_batch(options.batch_size, &mut batch)
            .map_err(|err| format!("{iface} : {err}"))?;
        if n == 0 {
            continue;
        }
        for record in &batch {
            let alerts = core.process_record(record);
            for alert in &alerts {
                if jsonl {
                    let _ = writeln!(out, "{}", alert.to_json());
                } else {
                    let _ = writeln!(
                        out,
                        "{}  {}",
                        okami_core::util::format_utc(alert.ts),
                        alert.message
                    );
                }
            }
            if !alerts.is_empty() {
                let _ = out.flush();
            }
            seen += 1;
            if max_packets.is_some_and(|limit| seen >= limit) {
                break;
            }
        }
        if max_packets.is_some_and(|limit| seen >= limit) {
            break;
        }
    }

    core.finish();
    if let Some(counters) = capture.counters() {
        core.stats.live_received = Some(counters.received);
        core.stats.live_dropped = Some(counters.dropped);
        if counters.dropped > 0 {
            eprintln!(
                "okami-core : {} paquets perdus par le pilote",
                counters.dropped
            );
        }
    }
    if jsonl {
        let _ = writeln!(out, "{}", core.stats.to_json());
    } else {
        let _ = writeln!(out, "\n{}", core.stats.to_human());
    }
    let _ = out.flush();
    Ok(())
}

#[cfg(not(feature = "live"))]
fn run_live(
    iface: &str,
    bpf: &str,
    _cfg: RuleConfig,
    _local: HashSet<IpAddr>,
    _jsonl: bool,
    _promisc: bool,
    _max_packets: Option<u64>,
) -> Result<(), String> {
    Err(format!(
        "capture live pas encore branchée dans ce binaire (interface « {iface} », filtre « {bpf} »).\n\
         Recompilez avec la feature `live` : cargo build --release --features live\n\
         (Npcap sous Windows, libpcap sous Linux/macOS)."
    ))
}

fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("{flag} attend une valeur"))
}

fn parse_f64(value: &str, flag: &str) -> Result<f64, String> {
    value
        .parse()
        .map_err(|_| format!("{flag} : nombre invalide « {value} »"))
}

fn parse_usize(value: &str, flag: &str) -> Result<usize, String> {
    value
        .parse()
        .map_err(|_| format!("{flag} : entier invalide « {value} »"))
}
