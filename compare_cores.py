#!/usr/bin/env python
"""
Compare les alertes du rejeu Python et du cœur Rust sur la même capture.

Les deux moteurs reçoivent le même fichier, la même configuration
(``okami.conf``, section ``[Rules]``) et les mêmes adresses locales. Le script
sort 0 si les alertes concordent (type, source, destination, horodatage,
message), 1 s'il reste une différence, 2 si un moteur n'a pas pu tourner.

Usage :
    .venv/Scripts/python compare_cores.py capture.pcap
    .venv/Scripts/python compare_cores.py capture.pcap --local-ip 192.168.1.10
    .venv/Scripts/python compare_cores.py capture.pcap --conf okami.conf
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare les alertes Python et Rust sur une capture PCAP.",
    )
    parser.add_argument("pcap", type=Path, help="fichier .pcap ou .pcapng")
    parser.add_argument(
        "--local-ip", action="append", default=[], metavar="IP",
        help="IP locale à exclure des alertes (répétable, virgules acceptées)",
    )
    parser.add_argument(
        "--conf", type=Path, default=None, metavar="FICHIER",
        help="okami.conf à utiliser pour les deux moteurs",
    )
    args = parser.parse_args(argv)

    if not args.pcap.exists():
        print(f"Fichier absent : {args.pcap}")
        return 2
    if args.conf is not None:
        if not args.conf.exists():
            print(f"Config absente : {args.conf}")
            return 2
        # Doit précéder l'import d'okami.config (lecture unique au chargement).
        os.environ["OKAMI_CONF"] = str(args.conf)

    from scapy.utils import PcapReader

    from okami import config
    from okami.core.replay import replay_packets
    from okami.core.rust_core import (
        RustCoreError,
        compare_reports,
        find_core_binary,
        run_pcap,
    )
    from okami.detection.rules import RuleSet

    binary = find_core_binary()
    if binary is None:
        print("Cœur Rust introuvable (OKAMI_CORE_BIN ou `cargo build --release` "
              "dans core-rs).")
        return 2
    local_ips = {
        ip.strip()
        for entry in args.local_ip
        for ip in entry.split(",")
        if ip.strip()
    }
    conf_path = args.conf
    if conf_path is None and config.CONFIG_FILE.exists():
        conf_path = config.CONFIG_FILE

    try:
        with PcapReader(str(args.pcap)) as reader:
            python_report = replay_packets(
                reader, rules=RuleSet.from_config(), local_srcs=local_ips,
            )
    except Exception as exc:  # capture illisible, moteur en échec
        print(f"Rejeu Python impossible ({args.pcap}) : {exc}")
        return 2
    try:
        rust_report = run_pcap(
            args.pcap, local_srcs=local_ips, conf_path=conf_path, binary=binary,
        )
    except RustCoreError as exc:
        print(f"Rejeu Rust impossible ({args.pcap}) : {exc}")
        return 2

    diffs = compare_reports(python_report, rust_report)
    print(
        f"{args.pcap} — Python : {python_report.packets} paquets, "
        f"{len(python_report.alerts)} alerte(s) ; Rust : "
        f"{rust_report.packets} paquets, {len(rust_report.alerts)} alerte(s)"
    )
    if diffs:
        print(f"\n{len(diffs)} différence(s) :")
        for line in diffs:
            print(f"  {line}")
        return 1
    print("Alertes identiques (type, source, destination, horodatage, message).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
