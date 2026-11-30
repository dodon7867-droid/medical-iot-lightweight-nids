import csv
import math
import sys
from collections import defaultdict
from datetime import datetime

from window_features import add_window_features


# 자체 추출기 컬럼명 : CICFlowMeter 컬럼명
FEATURES = {
    "Flow Duration": "Flow Duration",
    "Tot Fwd Pkts": "Total Fwd Packet",
    "Tot Bwd Pkts": "Total Bwd packets",
    "TotLen Fwd Pkts": "Total Length of Fwd Packet",
    "TotLen Bwd Pkts": "Total Length of Bwd Packet",
    "Fwd Pkt Len Max": "Fwd Packet Length Max",
    "Fwd Pkt Len Min": "Fwd Packet Length Min",
    "Fwd Pkt Len Mean": "Fwd Packet Length Mean",
    "Bwd Pkt Len Max": "Bwd Packet Length Max",
    "Bwd Pkt Len Min": "Bwd Packet Length Min",
    "Bwd Pkt Len Mean": "Bwd Packet Length Mean",
    "Pkt Len Min": "Packet Length Min",
    "Pkt Len Max": "Packet Length Max",
    "Pkt Len Mean": "Packet Length Mean",
    "Flow Byts/s": "Flow Bytes/s",
    "Flow Pkts/s": "Flow Packets/s",
    "Flow IAT Mean": "Flow IAT Mean",
    "Flow IAT Max": "Flow IAT Max",
    "Flow IAT Min": "Flow IAT Min",
    "Fwd IAT Min": "Fwd IAT Min",
    "Bwd IAT Min": "Bwd IAT Min",
    "Fwd Header Len": "Fwd Header Length",
    "Bwd Header Len": "Bwd Header Length",
    "FIN Flag Cnt": "FIN Flag Count",
    "SYN Flag Cnt": "SYN Flag Count",
    "RST Flag Cnt": "RST Flag Count",
    "PSH Flag Cnt": "PSH Flag Count",
    "ACK Flag Cnt": "ACK Flag Count",
}

WINDOWS = [
    "w10_flows",
    "w60_flows",
    "w60_dports",
    "w60_dsts",
]

CONTINUOUS = {
    "Fwd Pkt Len Mean",
    "Bwd Pkt Len Mean",
    "Pkt Len Mean",
    "Flow Byts/s",
    "Flow Pkts/s",
    "Flow IAT Mean",
}


def read_csv(path):
    with open(path, newline="") as file:
        return list(csv.DictReader(file))


def flow_key(row, reference=False):
    if reference:
        timestamp = datetime.strptime(
            row["Timestamp"],
            "%d/%m/%Y %I:%M:%S %p"
        )
    else:
        timestamp = datetime.fromtimestamp(
            int(row["Timestamp_us"]) // 1_000_000
        )

    return (
        row["Src IP"],
        int(row["Src Port"]),
        row["Dst IP"],
        int(row["Dst Port"]),
        int(row["Protocol"]),
        timestamp,
    )


def equal_feature(name, a, b):
    a = float(a)
    b = float(b)

    if not math.isfinite(a) or not math.isfinite(b):
        return False

    if name in CONTINUOUS:
        return math.isclose(
            a, b, rel_tol=1e-6, abs_tol=1e-6
        )

    return a == b


def main():
    if len(sys.argv) != 3:
        print("Usage: compare_features.py <ours.csv> <reference.csv>")
        sys.exit(1)

    ours = read_csv(sys.argv[1])
    reference = read_csv(sys.argv[2])
    if not ours or not reference:
        print("Result: FAIL (empty input)")
        sys.exit(1)

    our_groups = defaultdict(list)
    ref_groups = defaultdict(list)

    for row in ours:
        our_groups[flow_key(row)].append(row)

    for row in reference:
        ref_groups[flow_key(row, True)].append(row)

    matched = []

    for key, our_group in our_groups.items():
        ref_group = ref_groups.get(key, [])

        if len(our_group) != len(ref_group):
            continue

        our_group.sort(
            key=lambda row: int(row["Timestamp_us"])
        )

        if len(our_group) > 1:
            print("Duplicate flow key: paired by occurrence order")

        matched.extend(zip(our_group, ref_group))

    print(f"Our flows: {len(ours)}")
    print(f"Reference flows: {len(reference)}")
    print(f"Matched flows: {len(matched)}")
    print(f"Unmatched ours: {len(ours) - len(matched)}")
    print(f"Unmatched reference: {len(reference) - len(matched)}")
    if not matched:
        print("Flow matching: FAIL (no comparable rows; feature comparison not evaluated)")
        sys.exit(1)

    failed = 0

    print("\n=== CICFlowMeter Feature Comparison ===")

    for ours_col, ref_col in FEATURES.items():
        correct = 0

        for a, b in matched:
            if equal_feature(ours_col, a[ours_col], b[ref_col]):
                correct += 1

        total = len(matched)
        rate = correct / total * 100 if total else 0

        print(f"{ours_col:22s} {correct}/{total} ({rate:.2f}%)")
        failed += total - correct

    print("\n=== Window Feature Comparison ===")

    oracle = add_window_features([dict(row) for row in ours])

    for name in WINDOWS:
        correct = sum(
            int(a[name]) == int(b[name])
            for a, b in zip(ours, oracle)
        )

        print(f"{name:22s} {correct}/{len(ours)}")
        failed += len(ours) - correct

    print(f"\nFeature mismatches: {failed}")

    if len(matched) != len(ours) or len(matched) != len(reference):
        print("Flow matching: FAIL")
        sys.exit(1)

    print("Result:", "PASS" if failed == 0 else "FAIL")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
