import random

from src.behaviour import BehaviourDetector
from src.packets import PacketObservation
from src.traffic import ATTACKER_IP, ATTACKS, benign_flow


def run(packets):
    detector = BehaviourDetector()
    found = []
    for pkt in sorted(packets, key=lambda p: p.timestamp):
        found += detector.process_packet(pkt)
    return found + detector.flush()


def connect(t, src, dst, port, answered, sport=40000):
    """A TCP connection attempt, with the server's SYN-ACK if it was answered."""
    syn = PacketObservation(t, src, dst, sport, port, "TCP", 60, syn_flag=True)
    if not answered:
        return [syn]
    return [syn, PacketObservation(t + 0.02, dst, src, port, sport, "TCP", 60, syn_flag=True, ack_flag=True)]


def udp(t, src, dst, sport, dport):
    return PacketObservation(t, src, dst, sport, dport, "UDP", 100)


def test_attacks_are_named_and_give_one_alert_each():
    for name, rule in [("port scan", "port scan"), ("host sweep", "host sweep"), ("password guessing", "connection burst")]:
        found = run(ATTACKS[name](random.Random(3), 0.0, 1))
        assert [(f.rule, f.src_ip) for f in found] == [(rule, ATTACKER_IP)], name


def test_ordinary_traffic_gives_no_alert():
    rng = random.Random(7)
    assert run([p for i in range(1000) for p in benign_flow(rng, i * 0.1, i)]) == []


def test_a_browser_that_reaches_many_machines_is_not_a_scan():
    visits = [p for i in range(200) for p in connect(i * 0.1, "10.0.0.7", f"198.51.100.{i}", 443, answered=True)]
    assert run(visits) == []


def test_the_scanned_machine_is_not_blamed_for_its_answers():
    # The victim refuses 100 connections. Only the sender of the SYNs is the scanner.
    packets = []
    for port in range(1, 101):
        packets += connect(port * 0.01, "10.0.0.66", "10.0.0.5", port, answered=False)
        packets.append(PacketObservation(port * 0.01 + 0.001, "10.0.0.5", "10.0.0.66", port, 40000, "TCP", 54, ack_flag=True))
    assert {f.src_ip for f in run(packets)} == {"10.0.0.66"}


def test_a_scan_slower_than_the_window_is_missed():
    # A known blind spot: one port every 30 seconds is only 10 ports in the 5-minute window.
    slow = [p for i in range(60) for p in connect(i * 30.0, "10.0.0.66", "10.0.0.5", 1000 + i, answered=False)]
    assert run(slow) == []


def test_udp_scan_is_found_but_a_dns_server_is_not():
    scan = [udp(i * 0.1, "10.0.0.66", "10.0.0.5", 5555, 100 + i) for i in range(20)]
    assert [f.rule for f in run(scan)] == ["port scan"]

    dns = []
    for i in range(300):  # a busy server answers many clients on many ports
        client = f"10.0.{i % 3}.{i % 200}"
        dns += [udp(i * 0.05, client, "10.9.9.9", 30000 + i, 53), udp(i * 0.05 + 0.01, "10.9.9.9", client, 53, 30000 + i)]
    assert run(dns) == []


def test_a_long_attack_is_reported_again_after_five_minutes():
    packets = [p for i in range(8000) for p in connect(i * 0.05, "10.0.0.66", "10.0.0.5", 22, True, sport=1024 + i)]
    assert [f.rule for f in run(packets)] == ["connection burst", "connection burst"]  # 400 seconds


def test_memory_stays_small_after_the_traffic_is_gone():
    detector = BehaviourDetector()
    for i in range(5000):
        for p in connect(i * 0.01, f"10.{i % 200}.0.1", "10.0.0.5", 1000 + i % 7, answered=False):
            detector.process_packet(p)
        detector.process_packet(udp(i * 0.01, f"10.{i % 200}.0.1", "10.0.0.5", i, 53))
    detector.process_packet(udp(10_000.0, "10.0.0.1", "10.0.0.2", 1, 2))
    assert len(detector._failed_ports) + len(detector._failed_hosts) + len(detector._opened) == 0
    assert len(detector._udp_seen) == 1
