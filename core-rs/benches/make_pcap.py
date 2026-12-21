"""Génère une grosse capture pcap synthétique pour mesurer okami-core."""
import struct
import sys
import time
from pathlib import Path


def tcp_packet(sport: int, dport: int, flags: int) -> bytes:
    eth = bytes([0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2]) + struct.pack(
        ">H", 0x0800
    )
    tcp = struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 0x50, flags, 0x0400, 0, 0)
    ip = (
        bytes([0x45, 0])
        + struct.pack(">H", 20 + len(tcp))
        + bytes([0, 0, 0x40, 0, 64, 6, 0, 0])
        + bytes([10, 0, 0, 1])
        + bytes([10, 0, 0, 2])
    )
    return eth + ip + tcp


def main(path: str, count: int) -> None:
    packet = tcp_packet(40000, 80, 0x02)
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    start = time.perf_counter()
    with Path(path).open("wb") as handle:
        handle.write(header)
        for i in range(count):
            ts = 1_700_000_000 + i * 0.000_001
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            handle.write(
                struct.pack("<IIII", sec, usec, len(packet), len(packet)) + packet
            )
    elapsed = time.perf_counter() - start
    size = Path(path).stat().st_size
    print(f"{count} paquets ({size / 1e6:.0f} Mo) écrits en {elapsed:.1f} s")


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]))
