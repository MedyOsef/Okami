//! La CLI : sortie NDJSON, résumé, et refus explicite du live non branché.

mod common;

use std::process::Command;

use common::{cleanup, eth_ipv4_tcp, temp_dir, write_classic_pcap};

fn scan_pcap(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("scan.pcap");
    let packets: Vec<(f64, Vec<u8>)> = (0..25)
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

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_okami-core"))
        .args(args)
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
