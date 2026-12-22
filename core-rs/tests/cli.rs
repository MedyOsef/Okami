//! La CLI : sortie NDJSON, résumé, `--conf`/`--limit`, live.

mod common;

use std::path::Path;
use std::process::{Command, Output};

use common::{cleanup, eth_ipv4_tcp, temp_dir, write_classic_pcap};

fn scan_pcap_n(dir: &Path, n: usize) -> std::path::PathBuf {
    let path = dir.join("scan.pcap");
    let packets: Vec<(f64, Vec<u8>)> = (0..n)
        .map(|i| {
            (
                f64::from(i as u32) * 0.01,
                eth_ipv4_tcp(
                    "203.0.113.7",
                    "10.0.0.9",
                    (40_000 + i) as u16,
                    80,
                    0x02,
                    &[],
                ),
            )
        })
        .collect();
    write_classic_pcap(&path, &packets);
    path
}

fn scan_pcap(dir: &Path) -> std::path::PathBuf {
    scan_pcap_n(dir, 25)
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_okami-core"))
        .args(args)
        .env_remove("OKAMI_CONF")
        .output()
        .expect("exécution d'okami-core")
}

fn run_with_env(args: &[&str], key: &str, value: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_okami-core"))
        .args(args)
        .env(key, value)
        .output()
        .expect("exécution d'okami-core")
}

#[test]
fn cli_jsonl_alertes_puis_resume() {
    let dir = temp_dir("cli-jsonl");
    let path = scan_pcap(&dir);
    let output = run(&["--pcap", path.to_str().unwrap(), "--jsonl"]);
    assert!(
        output.status.success(),
        "stderr : {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(lines.len() >= 2);
    assert!(lines[0].contains("\"type\":\"alert\""));
    assert!(stdout.contains("\"kind\":\"scan_syn\""));
    let last = lines.last().unwrap();
    assert!(last.contains("\"type\":\"summary\""));
    assert!(last.contains("\"packets\":25"));
    cleanup(&dir);
}

#[test]
fn cli_local_exclut_la_source() {
    let dir = temp_dir("cli-local");
    let path = scan_pcap(&dir);
    let output = run(&["--pcap", path.to_str().unwrap(), "--local", "203.0.113.7"]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("paquets"));
    assert!(!stdout.contains("Scan SYN"));
    cleanup(&dir);
}

#[test]
#[cfg(not(feature = "live"))]
fn cli_live_refuse_explicitement() {
    let output = run(&["--iface", "Ethernet"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("pas encore branchée"), "stderr : {stderr}");
}

#[test]
fn cli_count_zero_refuse() {
    let output = run(&["--iface", "Ethernet", "--count", "0"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--count doit être >= 1"),
        "stderr : {stderr}"
    );
}

#[test]
#[cfg(not(feature = "live"))]
fn cli_list_ifaces_sans_feature() {
    let output = run(&["--list-ifaces"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--features live"), "stderr : {stderr}");
}

#[test]
fn cli_sans_source_affiche_l_aide() {
    let output = run(&[]);
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("USAGE"));
}

#[test]
fn cli_resume_contient_first_at_et_last_at() {
    let dir = temp_dir("cli-dates");
    let path = scan_pcap_n(&dir, 3);
    let output = run(&["--pcap", path.to_str().unwrap(), "--jsonl"]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let summary = stdout.lines().last().unwrap();
    assert!(summary.contains("\"packets\":3"));
    assert!(summary.contains("\"first_at\":0.000000,\"last_at\":0.020000"));
    cleanup(&dir);
}

#[test]
fn cli_conf_abaisse_le_seuil_syn() {
    let dir = temp_dir("cli-conf");
    let path = scan_pcap_n(&dir, 3);
    let conf = dir.join("okami.conf");
    std::fs::write(&conf, "[Rules]\nsyn_threshold = 3\n").unwrap();

    let sans_conf = run(&["--pcap", path.to_str().unwrap(), "--jsonl"]);
    assert!(sans_conf.status.success());
    assert!(!String::from_utf8_lossy(&sans_conf.stdout).contains("scan_syn"));

    let avec_conf = run(&[
        "--pcap",
        path.to_str().unwrap(),
        "--conf",
        conf.to_str().unwrap(),
        "--jsonl",
    ]);
    assert!(
        avec_conf.status.success(),
        "stderr : {}",
        String::from_utf8_lossy(&avec_conf.stderr)
    );
    assert!(String::from_utf8_lossy(&avec_conf.stdout).contains("\"kind\":\"scan_syn\""));

    // La surcharge CLI prime sur le fichier, quel que soit l'ordre.
    let surcharge = run(&[
        "--syn-threshold",
        "10",
        "--conf",
        conf.to_str().unwrap(),
        "--pcap",
        path.to_str().unwrap(),
        "--jsonl",
    ]);
    assert!(surcharge.status.success());
    assert!(!String::from_utf8_lossy(&surcharge.stdout).contains("scan_syn"));

    cleanup(&dir);
}

#[test]
fn cli_conf_absente_refuse() {
    let dir = temp_dir("cli-conf-missing");
    let conf = dir.join("absente.conf");
    let output = run(&["--conf", conf.to_str().unwrap(), "--list-ifaces"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--conf"), "stderr : {stderr}");
    cleanup(&dir);
}

#[test]
fn cli_okami_conf_env_est_lu() {
    let dir = temp_dir("cli-env-conf");
    let path = scan_pcap_n(&dir, 3);
    let conf = dir.join("okami.conf");
    std::fs::write(&conf, "[Rules]\nsyn_threshold = 3\n").unwrap();
    let output = run_with_env(
        &["--pcap", path.to_str().unwrap(), "--jsonl"],
        "OKAMI_CONF",
        conf.to_str().unwrap(),
    );
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("scan_syn"));
    cleanup(&dir);
}

#[test]
fn cli_limit_tronque_le_fichier() {
    let dir = temp_dir("cli-limit");
    let path = scan_pcap(&dir);
    let output = run(&["--pcap", path.to_str().unwrap(), "--limit", "5", "--jsonl"]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let summary = stdout.lines().last().unwrap();
    assert!(summary.contains("\"packets\":5"), "résumé : {summary}");
    assert!(!stdout.contains("scan_syn"));

    let zero = run(&["--pcap", path.to_str().unwrap(), "--limit", "0"]);
    assert!(!zero.status.success());
    cleanup(&dir);
}
