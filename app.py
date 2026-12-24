from __future__ import annotations

import argparse
from pathlib import Path

from src.config import AppConfig
from src.learn import learn_baseline
from src.pipeline import DetectionPipeline


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="AI-Powered Intrusion Detection System")
    parser.add_argument("--interface", help="Network interface to sniff", default=None)
    parser.add_argument("--bpf", help="BPF filter expression", default=None)
    parser.add_argument("--pcap", help="Replay packets from PCAP file", default=None)
    parser.add_argument("--mock", help="Use synthetic traffic", action="store_true")
    parser.add_argument(
        "--learn", metavar="CSV", default=None,
        help="do not detect: write the flows of this (normal) traffic to a CSV, for IDS_BASELINE_PATH",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    config = AppConfig.resolve()
    if args.interface:
        config.sniffer.interface = args.interface
    if args.bpf:
        config.sniffer.bpf_filter = args.bpf
    if args.pcap:
        config.sniffer.pcap_path = args.pcap
    if args.mock:
        config.sniffer.use_mock = True
    if args.learn:
        learn_baseline(config, Path(args.learn))
        return
    pipeline = DetectionPipeline(config)
    pipeline.start()


if __name__ == "__main__":
    main()

