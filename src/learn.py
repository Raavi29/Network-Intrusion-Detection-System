"""Write a baseline of your own normal traffic, so the model does not have to learn from invented data."""
from __future__ import annotations

import time
from pathlib import Path
from typing import List

import pandas as pd
from rich.console import Console

from .config import AppConfig
from .feature_engineer import FeatureEngineer, FlowResult
from .model import FEATURE_COLUMNS
from .packet_sniffer import build_packet_source

console = Console()


def learn_baseline(config: AppConfig, path: Path) -> int:
    """Collect flows until the PCAP ends or Ctrl+C, write them to `path` and return how many there were."""
    engineer = FeatureEngineer(config.features.flow_timeout_s, config.features.max_flows, config.features.min_packets)
    flows: List[FlowResult] = []
    source = build_packet_source(
        interface=config.sniffer.interface,
        bpf_filter=config.sniffer.bpf_filter,
        snaplen=config.sniffer.snaplen,
        promisc=config.sniffer.promisc,
        pcap_path=str(config.sniffer.pcap_path) if config.sniffer.pcap_path else None,
        use_mock=config.sniffer.use_mock,
    )
    source.start(lambda pkt: flows.extend(engineer.process_packet(pkt)))
    if not source.blocking:
        console.print("Learning. Use the network normally, then press Ctrl+C.")
        try:
            while source.failure() is None:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
    source.stop()
    flows.extend(engineer.flush())
    pd.DataFrame([f["features"] for f in flows], columns=FEATURE_COLUMNS).to_csv(path, index=False)
    console.print(f"{len(flows)} flows written to {path}")
    if len(flows) < 500:
        console.print("[yellow]That is a small sample. Record a longer time before you trust the model.[/]")
    console.print(f"Use it with: IDS_BASELINE_PATH={path} python app.py ...")
    return len(flows)
