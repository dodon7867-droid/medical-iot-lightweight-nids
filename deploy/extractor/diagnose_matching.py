"""Report CSV join coverage and timestamp offsets without adjusting comparison data."""

import argparse
import collections
import csv
import datetime
from pathlib import Path


def read_groups(path, reference):
    groups = collections.defaultdict(list)
    with path.open(newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            key = tuple(row[name] for name in ("Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol"))
            if reference:
                stamp = datetime.datetime.strptime(row["Timestamp"], "%d/%m/%Y %I:%M:%S %p")
                second = int(stamp.replace(tzinfo=datetime.timezone.utc).timestamp())
            else:
                second = int(row["Timestamp_us"]) // 1_000_000
            groups[key].append(second)
    return groups


def diagnose(ours_path, reference_path):
    ours = read_groups(ours_path, False)
    reference = read_groups(reference_path, True)
    offsets = collections.Counter()
    matching = 0
    comparable = 0
    for key in ours.keys() & reference.keys():
        a, b = sorted(ours[key]), sorted(reference[key])
        matching += sum((collections.Counter(a) & collections.Counter(b)).values())
        if len(a) == len(b):
            comparable += len(a)
            offsets.update(y - x for x, y in zip(a, b))
    print("Our rows:", sum(map(len, ours.values())))
    print("Reference rows:", sum(map(len, reference.values())))
    print("Common five-tuples:", len(ours.keys() & reference.keys()))
    print("Five-tuples only in ours/reference:", len(ours.keys() - reference.keys()), len(reference.keys() - ours.keys()))
    print("Exact matches with reference timestamp interpreted as UTC:", matching)
    print("Rows in equal-size five-tuple groups:", comparable)
    print("Reference minus extractor timestamp offsets (seconds):", dict(offsets.most_common(10)))
    if len(offsets) == 1:
        delta = next(iter(offsets))
        if delta != 0:
            print("Consistent offset observed; verify the reference JVM time zone before comparing again.")
    print("Diagnostic only. No timestamps or features modified.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ours", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    diagnose(args.ours, args.reference)
