//! `okami-core` — CLI de traitement d'une capture.
//!
//! ```text
//! okami-core --pcap capture.pcapng --jsonl
//! okami-core --pcap capture.pcap --local 192.168.1.10 --syn-threshold 30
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
okami-core — cœur de capture/détection d'Ōkami (fondations)

USAGE
  okami-core --pcap <fichier> [options]
  okami-core --help | --version

SOURCE
  --pcap <fichier>        Capture .pcap ou .pcapng à analyser
  --iface <nom>           Capture live (pas encore branchée — phase 2)

OPTIONS
  --jsonl                 Sortie NDJSON (une alerte par ligne + résumé)
  --local <ip>            Adresse locale à ne jamais signaler (répétable)
  --bpf <filtre>          Filtre BPF (live uniquement, conservé pour plus tard)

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

    if iface.is_some() && pcap.is_some() {
        return Err("choisissez une seule source : --pcap ou --iface".to_string());
    }
    if let Some(name) = iface {
        return Err(format!(
            "capture live pas encore branchée dans ces fondations (interface « {name} », filtre « {bpf} »).\n\
             Le parseur et les détecteurs Rust sont prêts ; la phase 2 ajoute le backend \
             Npcap/libpcap (feature `live`) et branche ses trames sur `Engine::process`.\n\
             En attendant, analysez un fichier : okami-core --pcap <fichier>"
        ));
    }
    let pcap = match pcap {
        Some(path) => path,
        None => {
            print!("{HELP}");
            return Err("aucune source : précisez --pcap <fichier>".to_string());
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
