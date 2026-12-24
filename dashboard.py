from __future__ import annotations

import json
import time
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from src.config import AppConfig

EVENT_PATH = AppConfig().model.artifact_dir / "events.jsonl"


def load_events(path: Path) -> pd.DataFrame:
    if not path.exists() or path.stat().st_size == 0:
        return pd.DataFrame()
    records = []
    with path.open("r", encoding="utf-8") as fp:
        for line in fp:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue  # a half-written last line while the pipeline is running
    if not records:
        return pd.DataFrame()
    df = pd.DataFrame(records)
    df["time"] = pd.to_datetime(df["timestamp"], unit="s")
    for column, default in (("detector", "model"), ("reason", "")):  # events from older versions
        df[column] = df[column].fillna(default) if column in df else default
    return df


def render_overview(df: pd.DataFrame, window: int) -> None:
    latest = df.tail(window)
    col1, col2, col3 = st.columns(3)
    scored = latest[latest["detector"] == "model"]  # the rules give a reason, not a score
    col1.metric("Flows scored", len(scored))
    # all alerts in the log: a busy network must not push them out of the window
    alerts = df[df["label"] != "benign"].copy()
    col2.metric("Alerts", len(alerts))
    col3.metric("Senders with alerts", alerts["flow"].map(lambda f: f["src_ip"]).nunique())

    st.subheader("Anomaly score")
    fig = px.scatter(
        scored,
        x="time",
        y="score",
        color="label",
        color_discrete_map={"benign": "#2a9d8f", "malicious": "#e63946"},
        title="Isolation Forest score per flow (lower = more unusual)",
        labels={"time": "time (UTC)"},
    )
    st.plotly_chart(fig, width="stretch")

    st.subheader("Alerts")
    alerts = alerts.tail(500)
    if alerts.empty:
        st.success("No alerts yet.")
        return
    flow = pd.json_normalize(alerts["flow"].tolist()).set_index(alerts.index)
    alerts = alerts.join(flow[["src_ip", "dst_ip", "dst_port", "protocol"]])
    st.dataframe(
        alerts[["time", "detector", "reason", "src_ip", "dst_ip", "dst_port", "protocol", "score"]].sort_values(
            "time", ascending=False
        ),
        width="stretch",
        hide_index=True,
        column_config={"time": "time (UTC)"},
    )


def main() -> None:
    st.set_page_config(page_title="IDS Dashboard", layout="wide")
    st.title("Intrusion Detection System")
    st.caption(f"Reads {EVENT_PATH}. Start the detector with `python app.py --mock` or `--interface`.")

    auto = st.sidebar.checkbox("Auto-refresh every 3 s", value=True, key="auto")
    window = st.sidebar.slider("Flows to show", 100, 5000, 1000, step=100)

    df = load_events(EVENT_PATH)
    if df.empty:
        st.info("Waiting for events. Run `python app.py --mock` in another terminal.")
    else:
        render_overview(df, window)

    if auto:
        time.sleep(3)
        st.rerun()


if __name__ == "__main__":
    main()
