"""Measure the detector on synthetic traffic, end to end (packets -> flows -> model and rules).

    python scripts/evaluate.py

The traffic comes from src/traffic.py and the model is trained on a synthetic baseline, so the
numbers describe this simulation only. They say nothing about real networks. For that, see
scripts/evaluate_rules.py, which uses real recorded attacks.
"""
from __future__ import annotations

import random
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.behaviour import BehaviourDetector  # noqa: E402
from src.config import ModelConfig  # noqa: E402
from src.evaluation import feature_frame  # noqa: E402
from src.feature_engineer import FeatureEngineer  # noqa: E402
from src.model import ModelManager  # noqa: E402
from src.traffic import ATTACKS, benign_flow  # noqa: E402

SEED = 2026
N_BENIGN = 1000
N_PER_ATTACK = 200


def detect(model: ModelManager, packets) -> tuple[int, int, int]:
    """Return (flows scored, flows the model flagged, alerts from the rules)."""
    engineer = FeatureEngineer(flow_timeout_s=5, max_flows=5000, min_packets=5)
    rules = BehaviourDetector()
    flows, alerts = [], 0
    for pkt in sorted(packets, key=lambda p: p.timestamp):
        flows += engineer.process_packet(pkt)
        alerts += len(rules.process_packet(pkt))
    flows += engineer.flush()
    alerts += len(rules.flush())
    if not flows:
        return 0, 0, alerts
    scores = model.pipeline.decision_function(feature_frame(flows))
    return len(flows), int((scores < model.config.anomaly_threshold).sum()), alerts


def main() -> None:
    rng = random.Random(SEED)
    with tempfile.TemporaryDirectory() as tmp:
        model = ModelManager(ModelConfig(artifact_dir=Path(tmp), baseline_path=None))
        model.load_or_train()

        benign = [p for i in range(N_BENIGN) for p in benign_flow(rng, i * 0.3, i)]  # five minutes, mixed
        scored, flagged, alerts = detect(model, benign)
        print(f"{'':<20}{'model':>18}{'rules':>18}")
        print(f"{'false alarms':<20}{f'{flagged} of {scored}':>18}{alerts:>18}")
        for name, make in ATTACKS.items():
            by_model = by_rules = 0
            for i in range(N_PER_ATTACK):
                _, flagged, alerts = detect(model, make(rng, 0.0, i))
                by_model += flagged > 0
                by_rules += alerts > 0
            print(f"{name:<20}{f'{by_model} of {N_PER_ATTACK}':>18}{f'{by_rules} of {N_PER_ATTACK}':>18}")


if __name__ == "__main__":
    main()
