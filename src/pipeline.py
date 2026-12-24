from __future__ import annotations

import threading
import time
from typing import Dict, List

from rich.console import Console

from .alerts import AlertManager
from .behaviour import BehaviourDetector, Finding
from .config import AppConfig
from .feature_engineer import FeatureEngineer, FlowResult
from .model import ModelManager, PredictionResult
from .packet_sniffer import PacketObservation, build_packet_source
from .storage import EventStore

console = Console()

# Finished flows are scored together, because scoring one alone takes as long as scoring hundreds.
BATCH_FLOWS = 256
BATCH_WAIT_S = 0.5


class DetectionPipeline:
    def __init__(self, config: AppConfig):
        self.config = config
        self.feature_engineer = FeatureEngineer(
            flow_timeout_s=self.config.features.flow_timeout_s,
            max_flows=self.config.features.max_flows,
            min_packets=self.config.features.min_packets,
        )
        self._waiting_flows: List[FlowResult] = []
        self._last_scored = time.monotonic()
        self._lock = threading.Lock()  # packets arrive on the capture thread, start() runs on another
        self.behaviour = BehaviourDetector(config.behaviour)
        self.model_manager = ModelManager(config.model)
        self.alert_manager = AlertManager(config.alerts)
        self.event_store = EventStore(config.model.artifact_dir / "events.jsonl")
        self.packet_source = build_packet_source(
            interface=self.config.sniffer.interface,
            bpf_filter=self.config.sniffer.bpf_filter,
            snaplen=self.config.sniffer.snaplen,
            promisc=self.config.sniffer.promisc,
            pcap_path=str(self.config.sniffer.pcap_path) if self.config.sniffer.pcap_path else None,
            use_mock=self.config.sniffer.use_mock,
        )

    def start(self) -> None:
        console.print("[bold green]Loading anomaly model...[/]")
        self.model_manager.load_or_train()
        console.print("[bold green]Model ready. Starting packet pipeline.[/]")
        self.packet_source.start(self.handle_packet)
        if self.packet_source.blocking:
            # A PCAP replay has already delivered every packet: score the flows still open and exit.
            self.flush()
            self.packet_source.stop()
            self.alert_manager.close()
            return
        try:
            while True:
                time.sleep(1)
                self.tick(time.time())
                error = self.packet_source.failure()
                if error is not None:
                    self.packet_source.stop()
                    raise RuntimeError(f"packet capture stopped: {error}") from error
        except KeyboardInterrupt:
            console.print("[yellow]Stopping pipeline[/]")
            self.packet_source.stop()
            self.flush()
            self.alert_manager.close()

    def handle_packet(self, packet: PacketObservation) -> None:
        with self._lock:
            self._report(self.behaviour.process_packet(packet))
            self._waiting_flows += self.feature_engineer.process_packet(packet)
            if len(self._waiting_flows) >= BATCH_FLOWS or time.monotonic() - self._last_scored >= BATCH_WAIT_S:
                self._score_waiting()

    def tick(self, now: float) -> None:
        """Runs every second, so alerts do not wait for the next packet when the network is quiet."""
        with self._lock:
            self._report(self.behaviour.tick(now))
            self._waiting_flows += self.feature_engineer.tick(now)
            self._score_waiting()

    def flush(self) -> None:
        with self._lock:
            self._waiting_flows += self.feature_engineer.flush()
            self._score_waiting()
            self._report(self.behaviour.flush())

    def _score_waiting(self) -> None:
        flows, self._waiting_flows = self._waiting_flows, []
        self._last_scored = time.monotonic()
        for flow, prediction in zip(flows, self.model_manager.predict_many(flows)):
            event = self._build_event(prediction, flow["features"])
            self.event_store.append(event)
            if prediction.label != "benign":
                self.alert_manager.send("IDS Alert", event)

    def _report(self, findings: List[Finding]) -> None:
        for finding in findings:
            event = {
                "timestamp": time.time(),
                "label": "malicious",
                "detector": finding.rule,
                "reason": finding.reason,
                "score": None,  # rules give a reason, not a score
                "flow": finding.to_metadata(),
                "features": {},
            }
            self.event_store.append(event)
            self.alert_manager.send("IDS Alert", event)

    def _build_event(self, prediction: PredictionResult, features: Dict[str, float]) -> Dict[str, object]:
        return {
            "timestamp": time.time(),
            "label": prediction.label,
            "detector": "model",
            "reason": "unusual flow" if prediction.label != "benign" else "",
            "score": round(prediction.score, 4),
            "flow": prediction.metadata,
            "features": features,
        }
