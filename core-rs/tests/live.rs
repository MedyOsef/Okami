//! Capture live : chargement dynamique de Npcap/libpcap, options, erreurs.
//!
//! Les tests réellement dépendants du pilote sont `#[ignore]` (à lancer à la
//! main avec `cargo test --features live -- --ignored`). Le test d'erreur,
//! lui, tourne partout : sans bibliothèque système il renvoie `Unavailable`,
//! avec elle une interface inconnue renvoie `Interface`.
#![cfg(feature = "live")]

use okami_core::live::{LiveCapture, LiveOptions};

#[test]
fn interface_inconnue_renvoie_une_erreur() {
    let err = LiveCapture::open(
        "okami-interface-qui-nexiste-pas",
        "",
        &LiveOptions::default(),
    )
    .err()
    .expect("une interface inconnue doit échouer");
    assert!(!err.to_string().is_empty());
}

#[test]
fn filtre_invalide_sur_une_interface_inconnue_echoue() {
    let err = LiveCapture::open(
        "okami-interface-qui-nexiste-pas",
        "not a valid bpf filter ((",
        &LiveOptions::default(),
    )
    .err()
    .expect("l'ouverture doit échouer avant le filtre");
    assert!(!err.to_string().is_empty());
}

#[cfg(windows)]
#[test]
#[ignore = "nécessite Npcap et l'accès aux adaptateurs"]
fn enumeration_et_filtre_sur_loopback() {
    let interfaces = okami_core::live::list_interfaces().expect("Npcap requis");
    assert!(interfaces
        .iter()
        .any(|iface| iface.name.contains("NPF_Loopback")));

    let capture = LiveCapture::open(
        r"\Device\NPF_Loopback",
        "udp port 53535",
        &LiveOptions::default(),
    )
    .expect("ouverture du loopback");
    // Npcap expose le loopback en DLT_NULL (0) ; une carte physique est en
    // Ethernet (1).
    assert!(matches!(
        capture.linktype(),
        okami_core::LinkType::Ethernet | okami_core::LinkType::Null
    ));
    assert!(capture.counters().is_some());
}
