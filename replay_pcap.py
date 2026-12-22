#!/usr/bin/env python
"""
Rejoue un fichier PCAP dans les détecteurs Ōkami — sans capture réseau.

Chaque paquet est rejoué avec son horodatage d'origine, comme en capture
directe (règles, score d'attaquant, et IA avec ``--ml``). Utile pour
analyser une capture a posteriori, tester une détection sur du trafic
réel ou préparer une démo.

Usage :
    .venv/Scripts/python replay_pcap.py capture.pcap
    .venv/Scripts/python replay_pcap.py capture.pcap --ml --local-ip 192.168.1.10
    .venv/Scripts/python replay_pcap.py capture.pcap --json rapport.json

Les fichiers produits par la rotation PCAP (``[Pcap]``) ou l'export de
l'interface sont lisibles directement.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from scapy.utils import PcapReader

from okami import config
from okami.core import replay_packets
from okami.core.rust_core import (
    RustCoreError,
    core_available,
    run_pcap,
    to_replay_report,
)
from okami.detection.rules import RuleSet


def _stamp(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%d/%m/%Y %H:%M:%S")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Rejoue un PCAP dans les détecteurs Ōkami (hors ligne).",
    )
    parser.add_argument("pcap", type=Path, help="fichier .pcap à rejouer")
    parser.add_argument(
        "--local-ip", action="append", default=[], metavar="IP",
        help="IP locale à exclure des alertes (répétable, virgules acceptées)",
    )
    parser.add_argument(
        "--ml", action="store_true",
        help="inclure l'inférence XGBoost (cadence [ML] check_packets)",
    )
    parser.add_argument(
        "--limit", type=int, default=None, metavar="N",
        help="ne rejouer que les N premiers paquets",
    )
    parser.add_argument(
        "--json", type=Path, default=None, metavar="FICHIER",
        help="écrire le rapport complet au format JSON",
    )
    parser.add_argument(
        "--engine", choices=("auto", "python", "rust"), default="auto",
        help="moteur de rejeu : auto = cœur Rust s'il est compilé (sans --ml), "
             "sinon Python",
    )
    args = parser.parse_args(argv)

    if not args.pcap.exists():
        print(f"Fichier absent : {args.pcap}")
        return 2

    local_ips = {
        ip.strip()
        for entry in args.local_ip
        for ip in entry.split(",")
        if ip.strip()
    }
    rules = RuleSet.from_config()

    engine = args.engine
    if engine == "auto":
        engine = "rust" if not args.ml and core_available() else "python"
    if engine == "rust" and args.ml:
        print(
            "L'inférence IA n'existe qu'avec le moteur Python : "
            "utilisez --engine python avec --ml."
        )
        return 2

    if engine == "rust":
        try:
            conf_path = config.CONFIG_FILE if config.CONFIG_FILE.exists() else None
            report = to_replay_report(
                run_pcap(
                    args.pcap, local_srcs=local_ips, max_packets=args.limit,
                    conf_path=conf_path,
                ),
                rules=rules,
            )
        except RustCoreError as exc:
            print(f"Rejeu Rust impossible ({args.pcap}) : {exc}")
            return 2
    else:
        try:
            with PcapReader(str(args.pcap)) as reader:
                report = replay_packets(
                    reader,
                    rules=rules,
                    local_srcs=local_ips,
                    use_ml=args.ml,
                    max_packets=args.limit,
                )
        except Exception as exc:  # pcap tronqué, format inconnu, lecture impossible
            print(f"Lecture impossible ({args.pcap}) : {exc}")
            return 2

    moteur = "cœur Rust" if engine == "rust" else "Python"
    print(f"Rejeu de {args.pcap} — {report.packets} paquets, "
          f"{report.duration:.1f} s de trafic ({moteur})")
    if report.first_at is not None:
        print(f"Période : {_stamp(report.first_at)} → "
              f"{_stamp(report.last_at or report.first_at)}")
    if args.ml:
        print(f"IA : {report.ml_detections} détection(s) "
              f"(seuil {config.ml_threshold:.2f})")

    if report.alerts:
        print(f"\n{len(report.alerts)} alerte(s) :")
        for alert in report.alerts:
            print(f"  [{_stamp(alert.at)}] {alert.message}")
    else:
        print("\nAucune alerte.")

    if report.top_sources:
        print("\nTop des sources suspectes :")
        for ip, score in report.top_sources[:5]:
            print(f"  {ip:<18} score {score}")

    if args.json is not None:
        args.json.write_text(
            json.dumps(report.to_dict(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        print(f"\nRapport JSON écrit : {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
