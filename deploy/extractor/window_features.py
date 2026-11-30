import csv
import sys
from collections import Counter, defaultdict


def add_window_features(rows):
    groups = defaultdict(list)

    for row in rows:
        second = int(row["Timestamp_us"]) // 1_000_000
        groups[row["Src IP"]].append((second, row))

    for group in groups.values():
        group.sort(key=lambda item: item[0])

        left10 = 0
        left60 = 0
        right = 0

        ports = Counter()
        destinations = Counter()

        while right < len(group):
            second = group[right][0]
            end = right

            # 같은 초에 시작한 Flow 모두 포함
            while end < len(group) and group[end][0] == second:
                row = group[end][1]

                ports[row["Dst Port"]] += 1
                destinations[row["Dst IP"]] += 1

                end += 1

            # 10초 시간창 경계 처리
            while left10 < end and group[left10][0] <= second - 10:
                left10 += 1

            # 60초 시간창 경계 처리
            while left60 < end and group[left60][0] <= second - 60:
                old = group[left60][1]

                port = old["Dst Port"]
                dst = old["Dst IP"]

                ports[port] -= 1
                destinations[dst] -= 1

                if ports[port] == 0:
                    del ports[port]

                if destinations[dst] == 0:
                    del destinations[dst]

                left60 += 1

            for i in range(right, end):
                row = group[i][1]

                row["w10_flows"] = end - left10
                row["w60_flows"] = end - left60
                row["w60_dports"] = len(ports)
                row["w60_dsts"] = len(destinations)

            right = end

    return rows


def main():
    if len(sys.argv) != 3:
        print("Usage: window_features.py <input.csv> <output.csv>")
        sys.exit(1)

    with open(sys.argv[1], newline="") as file:
        reader = csv.DictReader(file)
        fields = list(reader.fieldnames or [])
        rows = list(reader)

    rows = add_window_features(rows)

    for name in ("w10_flows", "w60_flows", "w60_dports", "w60_dsts"):
        if name not in fields:
            fields.append(name)

    with open(sys.argv[2], "w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Completed: {len(rows)} flows")


if __name__ == "__main__":
    main()
