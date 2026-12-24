# Network Intrusion Detection System

A Python IDS that watches network traffic in two ways and raises an alert when something looks like an attack. It reads live traffic, replays PCAP and PCAPNG files (the format Wireshark saves), or makes up traffic for a demo, and shows the results in a Streamlit dashboard.

1. **Rules** count connections per sender. They find port scans, host sweeps, password guessing and connection floods, and every alert says why.
2. **A model** (Isolation Forest) scores each finished flow by how unusual it is.

On real recorded attacks the rules found 8 of 9 and gave no false alarm on eight ordinary machines. The model alone is weak on real traffic. Both results are below, with what the system cannot see.

![Dashboard](docs/dashboard.png)

## How it works

```
                 -> BehaviourDetector (rules, per sender) ------------\
packet source                                                          -> EventStore + alerts -> dashboard
(scapy / PCAP    -> FeatureEngineer -> ModelManager ------------------/   artifacts/events.jsonl
 / mock)            (flows, 13 features)  (Isolation Forest)
```

### The rules

| Alert | When | Limits you can change |
|---|---|---|
| port scan | one sender gets no connection to 15 or more ports of one machine in 5 minutes | `IDS_SCAN_PORTS`, `IDS_SCAN_WINDOW_S` |
| host sweep | one sender gets no connection to the same port on 25 or more machines in 5 minutes | `IDS_SCAN_HOSTS`, `IDS_SCAN_WINDOW_S` |
| connection burst | one sender opens 100 connections to one service within 10 seconds (password guessing, HTTP floods) | `IDS_BURST_CONNECTIONS`, `IDS_BURST_WINDOW_S` |

Why failed connections? A browser also talks to many machines, but those machines answer. A scanner mostly knocks on closed doors. A connection counts as failed if nobody answers the TCP SYN with a SYN-ACK (or a first UDP packet with any reply) within 3 seconds. The same rule reports the same sender once every 5 minutes.

### The model

- A flow is one direction of a 5-tuple (source and destination address and port, protocol).
- A flow is scored when it sends a FIN or has been quiet for 5 seconds (`IDS_FLOW_TIMEOUT_S`). Flows shorter than 5 packets (`IDS_MIN_PACKETS`) are not scored.
- The 13 features are packet and byte counts, duration, packet and bit rate, packet length mean and spread, SYN, FIN and ACK ratios, mean inter-arrival time, and TCP/UDP flags.
- A flow whose score is below `IDS_ANOMALY_THRESHOLD` (default -0.05) is labelled `malicious`.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Live capture needs root (Linux/macOS) or Administrator (Windows). Using a BPF filter (`--bpf`) also needs libpcap (Npcap on Windows).

## Run

```bash
python app.py --mock                      # synthetic traffic, no privileges needed
python app.py --pcap capture.pcap         # replay a file, then exit
sudo python app.py --interface eth0       # live capture
streamlit run dashboard.py                # dashboard, reads artifacts/events.jsonl
```

Only capture traffic on a network you own or have permission to monitor.

**Teach the model your own network.** Without this it learns from invented traffic and will flag a lot of real traffic. Record a normal day, turn it into a baseline, then use it:

```bash
python app.py --pcap normal-day.pcapng --learn baseline.csv     # or --interface eth0 --learn baseline.csv
IDS_BASELINE_PATH=baseline.csv python app.py --interface eth0   # trains again when the file changes
```

Optional alerts go to Slack or email when the `IDS_SLACK_WEBHOOK` or `IDS_SMTP_*` variables are set (see `src/config.py`). A flood has thousands of flows, so you get one message per sender and detector every 5 minutes (`IDS_NOTIFY_EVERY_S`) that also says how many alerts were held back. All of them are in `events.jsonl`.

## Tests

```bash
python -m pytest                          # 44 tests, about a minute
python scripts/evaluate.py                # detection rates on synthetic attacks (a simulation)
python scripts/evaluate_rules.py          # real recorded attacks, downloads about 3 GB
```

`scripts/evaluate.py` runs 1,000 benign flows and 200 of each attack through the whole pipeline (fixed seed 2026). The attacks come from `src/traffic.py`, so this shows that the pipeline works, not how good it is:

| Traffic | Model | Rules |
|---|---|---|
| Benign flows, false alarms | 2 of 1,000 | 0 |
| SYN flood (one connection) | 200 of 200 | 0 of 200 |
| Bulk exfiltration | 200 of 200 | 0 of 200 |
| UDP flood | 200 of 200 | 0 of 200 |
| Port scan | 0 of 200 | 200 of 200 |
| Host sweep | 0 of 200 | 200 of 200 |
| Password guessing | 0 of 200 | 200 of 200 |

The two parts find different things: the model sees one strange flow, the rules see many ordinary ones.

## Results on real attacks: CSE-CIC-IDS2018

[CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html) is a public dataset ([on AWS](https://registry.opendata.aws/cse-cic-ids2018/)) with the network traffic of about 450 machines during planned attacks. `scripts/evaluate_rules.py` replays the captures of the attacked machines and compares the alerts with the published attack times and addresses. The numbers are in [docs/ids2018_results.json](docs/ids2018_results.json).

| Attack | Rules | Model: attacker's flows flagged |
|---|---|---|
| FTP password guessing | found after 2.5 s | none long enough to score |
| SSH password guessing | found after 34.6 s | 0 of 94,207 |
| DoS GoldenEye | found in the first second | 0 of 14,544 |
| DoS Slowloris | found in the first second | 0 of 4,763 |
| DoS SlowHTTPTest | found after 2.5 s | none long enough to score |
| DoS Hulk | found in the first second | 119 of 1,802,916 |
| Port scan from an infected machine, 28 Feb | found | 260 of 4,210 |
| Port scan from an infected machine, 1 Mar | found | 183 of 6,359 |
| Web attacks (login guessing, XSS, SQL injection) | **missed** | 0 of 199 |

False alarms on eight ordinary machines, picked at random from four other days (72,700 scored flows):

| | Rules | Model |
|---|---|---|
| Alerts | 0 | 4,959 (6.8% of the flows) |

How this was tested, so you can judge it:

- The limits of the rules were set before any of these captures were opened, and not changed afterwards.
- The model learned from two ordinary machines on 14 February, with a threshold that flags 1% of their flows. On machines of the same type it flags about 1% on other days too. On other types of Windows machine it flags 6% to 16%, because it only knows the first type.
- "Found" means at least one alert for the attacker's address during the published attack time. Times are counted from the attacker's first packet. For the infected machines there is no time, because they also send normal traffic.
- The dataset calls one attack SlowHTTPTest, but the packets go to port 21 (FTP) and look like the password guessing. The Hulk capture stops 13 minutes into the attack.
- No host sweep and no spread-out (distributed) attack is in this test.

## Evaluating the model on CIC-IDS2017

`scripts/evaluate_pcap.py` trains on a benign capture and tests on a labelled one. Download the PCAPs and the "TrafficLabelling" CSVs from the [CIC-IDS2017 page](https://www.unb.ca/cic/datasets/ids-2017.html), then:

```bash
python scripts/evaluate_pcap.py \
    --train-pcap Monday-WorkingHours.pcap \
    --test-pcap  Wednesday-workingHours.pcap \
    --labels     Wednesday-workingHours.pcap_ISCX.csv \
    --out wednesday.json
```

- Monday has no attacks, so the model learns "normal" from real traffic. Try `--max-packets 1000000` first to time it.
- The alert threshold is set from the benign training data only (`--percentile`, default 1% of training flows alert), never from the test labels.
- Flows are matched to the dataset's labels by 5-tuple, in either direction. Flows missing from the CSV are counted and left out.
- The report gives AUC (threshold-free), precision, recall and false-positive rate at the default and the calibrated threshold, and one row per attack type. Attack types the detector never scored, such as port scans, still appear, with `seen` = 0.
- The test is in `tests/test_evaluation.py`, which runs the same code on a synthetic day in the same CSV format. Those results say nothing about real data.

## Result on real data: CIC-IDS2017 flow statistics

`scripts/evaluate_cic_csv.py` trains on Monday (all benign) and tests on the other four days, using the labelled-flow CSVs from the dataset (no PCAPs). It rebuilds the 13 features from CICFlowMeter's statistics, so it tests the model and the feature design on real traffic, **not** the packet capture. Flows with fewer than 5 forward packets are never scored.

| Measure | Result |
|---|---|
| Flows tested / attacks among them | 2.30 million / 557,646 |
| Flows long enough to score | 596,374 |
| AUC, attack vs benign (0.5 = coin flip) | 0.78 |
| False alarms on benign test flows (threshold set for 1% on Monday) | 3.6% |
| DoS Hulk (144,430 flows scored) | 0 detected |
| DDoS (46,619 scored) | 0 detected, AUC 0.42 |
| PortScan (158,930 flows) | 131 scored, 0 detected |

**The Isolation Forest alone does not work on real traffic.** That is why the rules were added. Training it on the same day's benign flows removes the Monday-to-later-day shift but does not rescue it (AUC 0.30 to 0.84 depending on the day). The 13 features do carry signal: a supervised random forest reaches AUC 0.98 to 1.0 within a day, and 0.83 on DDoS and 0.98 on PortScan when trained on Monday to Wednesday, but it fails on Bot and Infiltration. The synthetic numbers above show the pipeline runs. They do not show the detector is good.

## Limitations

- **Attacks inside a normal connection are invisible.** SQL injection, XSS or malware in a download look like any other web visit, because the IDS never reads the content of packets.
- **Very slow scans are missed.** One port every 30 seconds never reaches 15 ports in 5 minutes. `tests/test_behaviour.py` records this.
- **Many attackers with a few connections each are missed**, because the rules count per sender. Faked sender addresses have the same effect.
- **The sensor must see both directions.** If it only sees one side, every connection looks unanswered and the scan rules give false alarms. The same can happen when a server that many people use goes down, or with peer-to-peer programs.
- **A monitoring tool or a vulnerability scanner looks like an attacker.** Expect alerts for your own.
- **The model needs your own baseline** (see "Teach the model your own network"), and even then most of its alerts are false.
- Not tested here: capture on Windows and macOS, and alerts through the real Slack or a real mail server (the tests use local stand-ins).

## Layout

```
app.py              command-line entry point
dashboard.py        Streamlit dashboard
src/                behaviour (rules), feature_engineer and model (Isolation Forest), pipeline, packet_sniffer, pcapfast,
                    learn, alerts, storage, traffic, evaluation, cicstats, config
tests/              pytest suite
scripts/            evaluate.py (synthetic), evaluate_rules.py (CSE-CIC-IDS2018),
                    evaluate_pcap.py and evaluate_cic_csv.py (CIC-IDS2017, model only)
archive/            an unrelated e-commerce site that was in this repository
```
