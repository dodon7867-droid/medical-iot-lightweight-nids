"""Offline regression for normal synthetic conversations; nothing is transmitted."""

import argparse
import collections
import csv
import ipaddress
from pathlib import Path
import struct
import subprocess


BASE = 1700000000 * 1_000_000
CLIENT = "192.0.2.10"
SERVER = "192.0.2.20"
OTHER = "192.0.2.21"


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def frame(src, dst, sport, dport, protocol, payload=b"", flags=0, seq=0, ack=0):
    src = ipaddress.IPv4Address(src).packed
    dst = ipaddress.IPv4Address(dst).packed
    if protocol == 17:
        transport = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
        offset = 6
    else:
        transport = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 4096, 0, 0) + payload
        offset = 16
    pseudo = src + dst + struct.pack("!BBH", 0, protocol, len(transport))
    check = checksum(pseudo + transport)
    if protocol == 17 and check == 0:
        check = 0xFFFF
    transport = transport[:offset] + struct.pack("!H", check) + transport[offset + 2:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport), 0, 0, 64, protocol, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return bytes.fromhex("0200000000020200000000010800") + ip + transport


def create_fixture(path):
    packets = []

    def udp(us, sport, dport, peer=SERVER, reply=False):
        src, dst = (peer, CLIENT) if reply else (CLIENT, peer)
        a, b = (dport, sport) if reply else (sport, dport)
        packets.append((BASE + us, frame(src, dst, a, b, 17, b"hello")))

    # An unanswered ordinary datagram and two completed conversations in the same second.
    udp(50_000, 40000, 18001)
    udp(100_000, 40001, 18002)
    udp(400_000, 40002, 18003, OTHER)
    udp(500_000, 40002, 18003, OTHER, reply=True)
    # A legitimate reply after a gap longer than the former idle timeout.
    udp(7_100_000, 40001, 18002, reply=True)
    for seconds, sport, port in [(10, 40003, 18004), (60, 40004, 18005)]:
        udp(seconds * 1_000_000, sport, port)
        udp(seconds * 1_000_000 + 100_000, sport, port, reply=True)
    # The next conversation segment retains its original direction.
    udp(121_200_000, 40001, 18002, reply=True)
    udp(121_300_000, 40001, 18002)

    # A normal TCP connection close with one repeated FIN (retransmission).
    for offset, reply, flags, seq, ack in [
        (0, False, 0x02, 100, 0),
        (100, True, 0x12, 200, 101),
        (200, False, 0x10, 101, 201),
        (300, False, 0x11, 101, 201),
        (400, False, 0x11, 101, 201),
        (500, True, 0x10, 201, 102),
        (600, True, 0x11, 201, 102),
        (700, False, 0x10, 102, 202),
    ]:
        src, dst = (SERVER, CLIENT) if reply else (CLIENT, SERVER)
        a, b = (18080, 41000) if reply else (41000, 18080)
        packets.append((BASE + 125_000_000 + offset, frame(src, dst, a, b, 6, flags=flags, seq=seq, ack=ack)))

    with path.open("wb") as out:
        out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for timestamp, packet in sorted(packets):
            sec, us = divmod(timestamp, 1_000_000)
            out.write(struct.pack("<IIII", sec, us, len(packet), len(packet)))
            out.write(packet)


def run(binary, args, output):
    with output.open("wb") as out:
        subprocess.run([str(binary.resolve()), *map(str, args)], stdout=out, check=True)
    with output.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def verify_expected(rows):
    assert len(rows) == 6, f"Expected 6 output flows, got {len(rows)}"
    assert all(len(row) == 38 for row in rows)
    by_key = {(int(r["Src Port"]), int(r["Timestamp_us"])): r for r in rows}
    assert len(by_key) == len(rows), "Duplicate output key"
    for port, start, duration, expected in [
        (40001, 100_000, 7_000_000, (2, 2, 2, 2)),
        (40002, 400_000, 100_000, (2, 2, 2, 2)),
        (40003, 10_000_000, 100_000, (1, 3, 3, 2)),
        (40004, 60_000_000, 100_000, (1, 2, 2, 1)),
        (40001, 121_200_000, 100_000, (1, 1, 1, 1)),
        (41000, 125_000_000, 600, (2, 2, 2, 1)),
    ]:
        row = by_key[port, BASE + start]
        assert int(row["Flow Duration"]) == duration, row
        cols = ("w10_flows", "w60_flows", "w60_dports", "w60_dsts")
        assert tuple(int(row[c]) for c in cols) == expected, row
        assert row["Src IP"] == CLIENT, row
    rollover = by_key[40001, BASE + 121_200_000]
    # The pinned Java constructor counts the new segment's first packet as
    # forward, then restores the old flow's endpoint orientation.
    assert (int(rollover["Tot Fwd Pkts"]), int(rollover["Tot Bwd Pkts"])) == (2, 0), rollover
    assert int(rollover["TotLen Fwd Pkts"]) == 10, rollover
    assert int(rollover["Fwd IAT Min"]) == 100_000, rollover
    assert int(rollover["Fwd Header Len"]) == 16, rollover
    tcp = by_key[41000, BASE + 125_000_000]
    assert (int(tcp["Tot Fwd Pkts"]), int(tcp["Tot Bwd Pkts"])) == (3, 3), tcp
    assert int(tcp["FIN Flag Cnt"]) == 2, tcp


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output_dir", type=Path)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    pcap = args.output_dir / "normal_boundary.pcap"
    create_fixture(pcap)
    offline = run(args.binary, [pcap], args.output_dir / "boundary_offline.csv")
    replay = run(args.binary, ["--replay", pcap], args.output_dir / "boundary_replay.csv")
    verify_expected(offline)
    verify_expected(replay)
    assert collections.Counter(tuple(r.items()) for r in offline) == collections.Counter(tuple(r.items()) for r in replay)
    print("Boundary regression: PASS (6 flows, 192 feature values)")


if __name__ == "__main__":
    main()
