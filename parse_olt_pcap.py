#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Decodifica os frames Layer 2 (EtherType 0x88B6) trocados com a OLT SFP Stick
48:E6:63:17:48:89, usando o protocolo mapeado em protocol_spec.md.

Uso:
    pip install scapy
    python parse_olt_pcap.py [captura.pcapng]

Requer scapy (`pip install scapy`). Sem argumentos, usa 'captura.pcapng'.
"""

import sys
from collections import Counter, defaultdict

try:
    from scapy.all import rdpcap, Ether
except ImportError:
    sys.exit("scapy é necessário: pip install scapy")

OLT_MAC = "48:e6:63:17:48:89"
HOST_MAC = "00:e0:4c:ad:05:2e"
ETHERTYPE = 0x88B6
MAGIC = 0xB958D63A

from olt_protocol import MSG_ID_NAMES, MSG_TYPES, decode_content


def be(data):
    return int.from_bytes(data, "big")


def parse(path, limit=None, only_olt=True):
    pkts = rdpcap(path)
    frames = []
    for idx, pkt in enumerate(pkts):
        if Ether not in pkt or pkt[Ether].type != ETHERTYPE:
            continue
        eth = pkt[Ether]
        broadcast = eth.dst.lower() == "ff:ff:ff:ff:ff:ff"
        if only_olt and not (OLT_MAC in (eth.src, eth.dst) or
                             (eth.src.lower() == HOST_MAC and broadcast)):
            continue
        pl = bytes(eth.payload)
        if len(pl) < 12:
            continue
        magic = be(pl[0:4])
        if magic != MAGIC:
            continue
        rec = {
            "idx": idx,
            "time": float(pkt.time),
            "dir": "O->H" if eth.src == OLT_MAC else "H->O",
            "dst": eth.dst,
            "tsx": be(pl[4:6]),
            "len": be(pl[6:8]),
            "type": pl[8],
            "type_name": MSG_TYPES.get(pl[8], f"0x{pl[8]:02x}"),
            "msg_id": be(pl[9:11]),
            "onuid": pl[11],
            "content": pl[12:12 + max(0, be(pl[6:8]) - 12)],
        }
        rec["msg_name"] = MSG_ID_NAMES.get(rec["msg_id"], f"0x{rec['msg_id']:04x}")
        frames.append(rec)
        if limit and len(frames) >= limit:
            break
    return frames


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "captura.pcapng"
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else None
    frames = parse(path, limit)

    print(f"=== {path}: {len(frames)} frames L2 EtherType 0x{ETHERTYPE:04X} ===\n")
    pending = {}
    for f in frames:
        target = "broadcast" if f["dst"].lower() == "ff:ff:ff:ff:ff:ff" else f["dst"]
        flag = ""
        if f["dir"] == "H->O":
            pending[f["tsx"]] = f
        elif f["tsx"] in pending:
            flag = f"  (resposta de #{pending[f['tsx']]['idx']})"
        print(f"#{f['idx']:5d} t={f['time']:.6f} {f['dir']} -> {target:17s} "
              f"tsx={f['tsx']:5d} (0x{f['tsx']:04x}) len={f['len']:3d} "
              f"type={f['type_name']:12s} msg=0x{f['msg_id']:04x} {f['msg_name']:24s} "
              f"onu=0x{f['onuid']:02x} content={decode_content(f['msg_id'], f['content'])}{flag}")

    print("\n=== Resumo por operação ===")
    counts = Counter((f["dir"], f["type_name"], f["msg_name"]) for f in frames)
    for (direction, typ, name), n in sorted(counts.items()):
        print(f"  {direction} {typ:12s} {name:24s} {n:6d}")


if __name__ == "__main__":
    main()
