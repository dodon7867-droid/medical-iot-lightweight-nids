"""Export offline inference inputs in the model metadata's feature order."""
import argparse
import csv
import json
import math
import struct
from pathlib import Path


def convert(source, meta_path, csv_path, binary_path):
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    features = meta["features"]
    if not features or len(set(features)) != len(features) or len(features) != meta["n_features"]:
        raise ValueError("Invalid model feature metadata")

    with source.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        fields = reader.fieldnames or []
        missing = set(features) - set(fields)
        if missing or len(set(fields)) != len(fields):
            raise ValueError(f"Invalid input columns; missing: {sorted(missing)}")
        time_cols = [f for f in fields if "IAT" in f or "Duration" in f or f.endswith("/s")]
        rows = []
        excluded = replaced = 0
        for row in reader:
            if None in row or any(value is None for value in row.values()):
                raise ValueError(f"Malformed CSV row {reader.line_num}")
            if any(float(row[f]) < 0 for f in time_cols):
                excluded += 1
                continue
            values = []
            for f in features:
                value = float(row[f])
                if not math.isfinite(value):
                    value = -1.0
                    replaced += 1
                values.append(value)
            rows.append(values)

    if not rows:
        raise ValueError("No valid input rows")
    packed = [struct.pack(f"<{len(features)}f", *row) for row in rows]
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(features)
        writer.writerows(rows)
    with binary_path.open("wb") as handle:
        handle.writelines(packed)
    print(f"Model features: {len(features)}")
    print(f"Input rows: {len(rows)}")
    print(f"Non-finite values replaced: {replaced}")
    print(f"Negative-time rows excluded: {excluded}")
    print(f"Binary size: {binary_path.stat().st_size}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("meta", type=Path)
    parser.add_argument("csv_output", type=Path)
    parser.add_argument("binary_output", type=Path)
    args = parser.parse_args()
    distinct = {p.resolve() for p in (args.source, args.meta, args.csv_output, args.binary_output)}
    if len(distinct) != 4:
        parser.error("Use separate source, metadata, CSV and binary paths")
    convert(args.source, args.meta, args.csv_output, args.binary_output)
