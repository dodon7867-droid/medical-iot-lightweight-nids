# Virtual clinic recordings

Flow files from our [virtual clinic](../../deploy/lab/TOPOLOGY.md). The packets were captured on the
virtual router's links and turned into flows by our
[flow extractor](../../deploy/extractor/README.md). All addresses belong to the isolated lab
(`10.0.x.x` inside the clinic, `203.0.113.x` for outside hosts).

| File | Flows | Benign | Attack flows | Length | Used for |
|---|---|---|---|---|---|
| `runA_v2_flows.csv` | 3,467 | 3,457 | 10 | about 1.9 h | Retraining, alert settings and the communication profile |
| `runB_v2_flows.csv` | 4,255 | 4,240 | 15 | about 2.2 h | Final evaluation, run once |

Attack flows by stage (reconnaissance, device password guessing, lateral movement, exfiltration):
recording A has 3, 2, 2 and 3; recording B has 3, 3, 4 and 5.

## Columns

Each file has 38 columns: the flow key (`Src IP`, `Src Port`, `Dst IP`, `Dst Port`, `Protocol`), the
start time in microseconds (`Timestamp_us`), 28 flow statistics named as in CICFlowMeter, and four
counts of recent activity from the same source (`w10_flows`, `w60_flows`, `w60_dports`, `w60_dsts`).
The seven model inputs are listed in [`c/meta.json`](../../c/meta.json).

## Labels

The files carry no label column. A flow is an attack flow when it falls inside an attack period of
the matching time log (with a 2-second margin) and involves that period's source and destination:

- [`results/alerts/runA_v2_timelog_pcap.csv`](../../results/alerts/runA_v2_timelog_pcap.csv)
- [`results/alerts/runB_v2_timelog_pcap.csv`](../../results/alerts/runB_v2_timelog_pcap.csv)

Flows to or from the attacker VM (`203.0.113.7`) that do not match an attack row are assigned
to the latest attack stage whose start time, minus the same 2-second margin, is no later than
the flow's start time. Such flows before the first attack stage's start margin are excluded
as setup traffic. All remaining flows are benign. [`src/lab.py`](../../src/lab.py) holds the exact rule.

## Checksums

```
e66c27b522bcf6b5efcb3e3442bc6cf3ae20f438522434dae3138b74b961aa05  runA_v2_flows.csv
f1cb990b3d92a3d78290353bf98ff29ff59857b80ca444f8a3aeaa5cfbb30834  runB_v2_flows.csv
```

The packet captures behind these files are kept in the team Drive, not in this repository.
