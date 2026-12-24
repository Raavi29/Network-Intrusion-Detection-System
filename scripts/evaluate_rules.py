"""Test the rules and the model on real recorded attacks (CSE-CIC-IDS2018).

    python scripts/evaluate_rules.py --out docs/ids2018_results.json

The dataset is public: https://registry.opendata.aws/cse-cic-ids2018/ . It has one capture per machine
and day, inside zip files of about 40 GB. This script reads only the machines it needs out of those
zips (about 3 GB to download, 6 GB on disk in --dir) and then replays them.

The attack times and addresses below come from https://www.unb.ca/cic/datasets/ids-2018.html .
That page gives local time; the packets show that it is UTC-4.

Three groups of captures:
  train   two ordinary machines on 14 February. Only the model learns from them.
  attack  the attacked machines, on days with an attack that one packet capture can show.
  normal  eight machines picked at random (seed 2026) on four other days, with no listed attack.
The rule limits in src/config.py were chosen before the attack and normal captures were opened.
"""
from __future__ import annotations

import argparse
import io
import json
import shutil
import sys
import time
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.behaviour import BehaviourDetector  # noqa: E402
from src.evaluation import feature_frame, train_model  # noqa: E402
from src.feature_engineer import FeatureEngineer  # noqa: E402
from src.packet_sniffer import read_observations  # noqa: E402

BUCKET = "https://cse-cic-ids2018.s3.amazonaws.com/Original Network Traffic and Log data/"
EC2 = "capEC2AMAZ-O4EL3NG-"
TRAIN = [("Wednesday-14-02-2018", [EC2 + "172.31.69.10"]), ("Wednesday-14-02-2018", [EC2 + "172.31.69.11"])]

# day, files, [(attack, sender, start, end)]
ATTACKS = [
    ("Wednesday-14-02-2018", ["UCAP172.31.69.25"], [
        ("FTP password guessing", "18.221.219.4", "10:32", "12:09"),
        ("SSH password guessing", "13.58.98.64", "14:01", "15:31")]),
    ("Thursday-15-02-2018", ["UCAP172.31.69.25"], [
        ("DoS GoldenEye", "18.219.211.138", "09:26", "10:09"),
        ("DoS Slowloris", "18.217.165.70", "10:59", "11:40")]),
    ("Friday-16-02-2018", ["UCAP172.31.69.25-part1.pcap"], [
        ("DoS SlowHTTPTest", "13.59.126.31", "10:12", "11:08"),
        ("DoS Hulk", "18.219.193.20", "13:45", "14:19")]),
    ("Thursday-22-02-2018", ["UCAP172.31.69.28"], [
        ("Web attacks (login guessing, XSS, SQL)", "18.218.115.60", "10:17", "16:29")]),
    ("Wednesday-28-02-2018", [EC2 + "172.31.69.24- part1", EC2 + "172.31.69.24-part2"], [
        ("Scan from an infected machine, 28 Feb", "172.31.69.24", "10:50", "14:40")]),
    ("Thursday-01-03-2018", [EC2 + "172.31.69.13 part1", EC2 + "172.31.69.13 part2", EC2 + "172.31.69.13 part3"], [
        ("Scan from an infected machine, 1 Mar", "172.31.69.13", "09:57", "15:37")]),
]
NORMAL = [
    ("Thursday-15-02-2018", ["capPC1-172.31.67.76"]),
    ("Thursday-15-02-2018", ["capWIN-J6GMIG1DQE5-172.31.64.61"]),
    ("Friday-16-02-2018", ["capPC1-172.31.67.14"]),
    ("Friday-16-02-2018", [EC2 + "172.31.66.97"]),
    ("Thursday-22-02-2018", ["capDESKTOP-AN3U28N-172.31.64.26"]),
    ("Thursday-22-02-2018", ["capPC1-172.31.66.118"]),
    ("Friday-23-02-2018", ["capPC1-172.31.65.79"]),
    ("Friday-23-02-2018", [EC2 + "172.31.67.20"]),
]


class RemoteFile(io.RawIOBase):
    """A file on a web server that can be read in parts, so zipfile can open it without a full download."""

    def __init__(self, url: str):
        self.url = urllib.parse.quote(url, safe=":/")
        self.at = 0
        with urllib.request.urlopen(urllib.request.Request(self.url, method="HEAD"), timeout=60) as r:
            self.size = int(r.headers["Content-Length"])

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.at

    def seek(self, offset: int, whence: int = 0) -> int:
        self.at = offset + (0, self.at, self.size)[whence]
        return self.at

    def readinto(self, buffer) -> int:
        wanted = min(len(buffer), self.size - self.at)
        if wanted <= 0:
            return 0
        request = urllib.request.Request(self.url, headers={"Range": f"bytes={self.at}-{self.at + wanted - 1}"})
        with urllib.request.urlopen(request, timeout=120) as r:
            data = r.read()
        buffer[: len(data)] = data
        self.at += len(data)
        return len(data)


def fetch(folder: Path, day: str, name: str) -> Path:
    path = folder / f"{day}__{name}".replace(" ", "_")
    if not path.exists():
        print(f"  downloading {day} {name}", flush=True)
        part = path.with_name(path.name + ".part")
        archive = zipfile.ZipFile(io.BufferedReader(RemoteFile(BUCKET + day + "/pcap.zip"), 8 << 20))
        with archive.open("pcap/" + name) as src, part.open("wb") as dst:
            shutil.copyfileobj(src, dst, 1 << 22)
        part.rename(path)
    return path


def replay(folder: Path, day: str, names: list[str], attack_starts: dict[str, float] | None = None):
    """Return (flows, rule findings, first attack packet per sender, packets) for one machine and day."""
    engineer = FeatureEngineer(flow_timeout_s=5, max_flows=200_000, min_packets=5)
    rules = BehaviourDetector()
    flows, findings, count = [], [], 0
    waiting_for = dict(attack_starts or {})  # sender -> time from which its packets belong to the attack
    first_packet: dict[str, float] = {}
    for name in names:
        for pkt in read_observations(str(fetch(folder, day, name))):
            count += 1
            if pkt is None:
                continue
            flows += engineer.process_packet(pkt)
            findings += rules.process_packet(pkt)
            if pkt.src_ip in waiting_for and pkt.timestamp >= waiting_for[pkt.src_ip]:
                first_packet[pkt.src_ip] = pkt.timestamp
                del waiting_for[pkt.src_ip]
    flows += engineer.flush()
    findings += rules.flush()
    return flows, findings, first_packet, count


def to_epoch(day: str, clock: str) -> float:
    _, d, m, y = day.split("-")
    local = datetime.strptime(f"{y}-{m}-{d} {clock}", "%Y-%m-%d %H:%M")
    return local.replace(tzinfo=timezone(timedelta(hours=-4))).timestamp()


SLACK_S = 300  # the published times are rounded


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dir", default="data/ids2018", help="where the captures are kept")
    p.add_argument("--out", help="write the results as JSON")
    a = p.parse_args()
    folder = Path(a.dir)
    folder.mkdir(parents=True, exist_ok=True)
    started = time.time()

    print("training the model on two ordinary machines", flush=True)
    train_flows = []
    for day, names in TRAIN:
        train_flows += replay(folder, day, names)[0]
    model = train_model(train_flows, folder / "model").pipeline
    limit = float(np.percentile(model.decision_function(feature_frame(train_flows)), 1.0))
    print(f"  {len(train_flows):,} flows, threshold {limit:+.4f} (1% of them would alert)\n", flush=True)

    def flagged(flows) -> int:
        return int((model.decision_function(feature_frame(flows)) < limit).sum()) if flows else 0

    results = {"train_flows": len(train_flows), "model_threshold": limit, "attacks": [], "normal": []}
    print(f"{'attack':<42}{'rules':>30}{'model: flows flagged':>28}")
    for day, names, attacks in ATTACKS:
        starts = {sender: to_epoch(day, start) - SLACK_S for _, sender, start, _ in attacks}
        flows, findings, first_packet, count = replay(folder, day, names, starts)
        others = [f for f in findings if f.src_ip not in {s for _, s, _, _ in attacks}]
        for attack, sender, start, end in attacks:
            begin, stop = starts[sender], to_epoch(day, end) + SLACK_S
            hits = [f for f in findings if f.src_ip == sender and begin <= f.last_seen <= stop]
            # an infected machine of the network also sends normal traffic, so its first packet means nothing
            first = None if sender.startswith("172.31.") else first_packet.get(sender)
            mine = [f for f in flows if f["metadata"]["src_ip"] == sender
                    and begin <= f["metadata"]["last_seen"] <= stop]
            row = {
                "attack": attack, "day": day, "sender": sender, "packets_in_capture": count,
                "rules": sorted({f.rule for f in hits}), "rule_alerts": len(hits),
                "seconds_to_first_alert": round(hits[0].last_seen - first, 1) if hits and first else None,
                "model_flows_scored": len(mine), "model_flows_flagged": flagged(mine),
                "alerts_about_other_senders": [f"{f.rule}: {f.src_ip}, {f.reason}" for f in others],
            }
            results["attacks"].append(row)
            delay = f" after {row['seconds_to_first_alert']} s" if first else ""
            rule = f"{', '.join(row['rules'])}{delay}" if hits else "missed"
            print(f"{attack:<42}{rule:>30}{row['model_flows_flagged']:>14,} of {len(mine):>9,}", flush=True)

    print(f"\n{'ordinary machine':<54}{'rule alerts':>12}{'model alerts':>14}{'flows':>9}")
    for day, names in NORMAL:
        flows, findings, _, count = replay(folder, day, names)
        row = {
            "day": day, "machine": names[0], "packets": count, "flows_scored": len(flows),
            "rule_alerts": [f"{f.rule}: {f.src_ip}, {f.reason}" for f in findings], "model_alerts": flagged(flows),
        }
        results["normal"].append(row)
        print(f"{day + ' ' + names[0]:<54}{len(findings):>12}{row['model_alerts']:>14}{len(flows):>9,}", flush=True)

    print(f"\n{time.time() - started:.0f} s")
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps(results, indent=2) + "\n")
        print("written to", a.out)


if __name__ == "__main__":
    main()
