"""Rules that watch one sender over many connections.

The Isolation Forest judges one flow at a time, so it cannot see attacks where every single
connection looks harmless: a port scan is thousands of one-packet flows, and password guessing is
thousands of ordinary logins. These three rules count connections per sender instead:

  port scan         one sender fails to connect to many ports of one machine
  host sweep        one sender fails to connect to the same port on many machines
  connection burst  one sender opens very many connections to one service in a few seconds
                    (password guessing, HTTP floods)

A scan is recognised by its FAILED connections. A browser also talks to many machines, but those
answer. A connection failed if a TCP SYN gets no SYN-ACK, or a first UDP packet gets no reply,
within `ANSWER_WAIT_S`. So the sensor must see both directions of the traffic.
"""
from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Deque, Dict, List, Tuple

from .config import BehaviourConfig
from .packets import PacketObservation

ANSWER_WAIT_S = 3.0
SWEEP_INTERVAL_S = 30.0
MAX_WAITING = 200_000  # a flood must not fill the memory

Conn = Tuple[str, str, int, int, str]


@dataclass(slots=True)
class Finding:
    rule: str
    reason: str
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    last_seen: float

    def to_metadata(self) -> Dict[str, float | str]:
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "last_seen": self.last_seen,
        }


class BehaviourDetector:
    def __init__(self, config: BehaviourConfig | None = None):
        self.config = config or BehaviourConfig()
        self._waiting: "OrderedDict[Conn, float]" = OrderedDict()  # connection -> time of its first packet
        self._udp_seen: Dict[Conn, float] = {}  # UDP has no SYN, so remember who already talked to whom
        self._failed_ports: Dict[Tuple[str, str, str], Dict[int, float]] = {}  # (src, dst, protocol) -> port: time
        self._failed_hosts: Dict[Tuple[str, int, str], Dict[str, float]] = {}  # (src, port, protocol) -> host: time
        self._opened: Dict[Tuple[str, str, int], Deque[float]] = {}  # (src, dst, port) -> times
        self._alerted: Dict[Tuple[str, str], float] = {}  # (rule, src) -> time of the last alert
        self._last_sweep = float("-inf")

    def process_packet(self, pkt: PacketObservation) -> List[Finding]:
        now = pkt.timestamp
        found = self._give_up_waiting(now - ANSWER_WAIT_S)
        if pkt.protocol == "TCP":
            if pkt.syn_flag:
                found += self._tcp_handshake(pkt)
        elif pkt.protocol == "UDP":
            self._udp(pkt)
        if now - self._last_sweep >= SWEEP_INTERVAL_S:
            self._last_sweep = now
            self._forget_old(now)
        return found

    def tick(self, now: float) -> List[Finding]:
        """Call this every second during a live capture: after a scan the network may be silent."""
        return self._give_up_waiting(now - ANSWER_WAIT_S)

    def flush(self) -> List[Finding]:
        """The capture is over: connections still waiting for an answer did not get one."""
        return self._give_up_waiting(float("inf"))

    # ---------------------------------------------------------------- reading packets

    def _tcp_handshake(self, pkt: PacketObservation) -> List[Finding]:
        if pkt.ack_flag:  # SYN-ACK: the other side accepted the connection
            self._waiting.pop((pkt.dst_ip, pkt.src_ip, pkt.dst_port, pkt.src_port, "TCP"), None)
            return []
        key = (pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, "TCP")
        if key in self._waiting:
            return []  # the same SYN sent again
        self._wait_for_answer(key, pkt.timestamp)
        return self._check_burst(pkt)

    def _udp(self, pkt: PacketObservation) -> None:
        key = (pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, "UDP")
        reply_to = (pkt.dst_ip, pkt.src_ip, pkt.dst_port, pkt.src_port, "UDP")
        if reply_to in self._udp_seen:
            self._waiting.pop(reply_to, None)
        elif key not in self._udp_seen:
            self._wait_for_answer(key, pkt.timestamp)
        else:
            self._udp_seen[key] = pkt.timestamp
            return
        self._udp_seen[reply_to if reply_to in self._udp_seen else key] = pkt.timestamp

    def _wait_for_answer(self, key: Conn, now: float) -> None:
        if len(self._waiting) >= MAX_WAITING:
            self._waiting.popitem(last=False)
        self._waiting[key] = now

    # ---------------------------------------------------------------- the rules

    def _check_burst(self, pkt: PacketObservation) -> List[Finding]:
        key = (pkt.src_ip, pkt.dst_ip, pkt.dst_port)
        times = self._opened.setdefault(key, deque(maxlen=self.config.burst_connections))
        times.append(pkt.timestamp)
        if len(times) < self.config.burst_connections or pkt.timestamp - times[0] > self.config.burst_window_s:
            return []
        reason = (
            f"{len(times)} connections to {pkt.dst_ip} port {pkt.dst_port} "
            f"in {pkt.timestamp - times[0]:.1f} s"
        )
        return self._alert("connection burst", reason, pkt.src_ip, pkt.dst_ip, pkt.dst_port, "TCP", pkt.timestamp)

    def _give_up_waiting(self, before: float) -> List[Finding]:
        found: List[Finding] = []
        while self._waiting:
            key, started = next(iter(self._waiting.items()))
            if started > before:
                break
            del self._waiting[key]
            found += self._failed(key, started)
        return found

    def _failed(self, key: Conn, when: float) -> List[Finding]:
        src, dst, _, port, protocol = key
        ports = self._failed_ports.setdefault((src, dst, protocol), {})
        ports[port] = when
        hosts = self._failed_hosts.setdefault((src, port, protocol), {})
        hosts[dst] = when
        found: List[Finding] = []
        if len(ports) >= self.config.scan_ports:
            self._drop_old(ports, when)
            if len(ports) >= self.config.scan_ports:
                reason = f"no answer from {len(ports)} ports of {dst} in {when - min(ports.values()):.0f} s"
                found += self._alert("port scan", reason, src, dst, port, protocol, when)
        if len(hosts) >= self.config.scan_hosts:
            self._drop_old(hosts, when)
            if len(hosts) >= self.config.scan_hosts:
                reason = f"no answer on port {port} from {len(hosts)} machines in {when - min(hosts.values()):.0f} s"
                found += self._alert("host sweep", reason, src, dst, port, protocol, when)
        return found

    def _alert(self, rule: str, reason: str, src: str, dst: str, port: int, protocol: str, when: float) -> List[Finding]:
        """One alert per rule and sender every `repeat_after_s`, so a long attack is not a thousand alerts."""
        last = self._alerted.get((rule, src))
        if last is not None and when - last < self.config.repeat_after_s:
            return []
        self._alerted[(rule, src)] = when
        return [Finding(rule, reason, src, dst, port, protocol, when)]

    # ---------------------------------------------------------------- forgetting

    def _drop_old(self, table: Dict, now: float) -> None:
        for item in [k for k, seen in table.items() if now - seen > self.config.scan_window_s]:
            del table[item]

    def _forget_old(self, now: float) -> None:
        for tables in (self._failed_ports, self._failed_hosts):
            for key in list(tables):
                self._drop_old(tables[key], now)
                if not tables[key]:
                    del tables[key]
        for key in [k for k, times in self._opened.items() if now - times[-1] > self.config.burst_window_s]:
            del self._opened[key]
        self._drop_old(self._udp_seen, now)
        for key in [k for k, when in self._alerted.items() if now - when > self.config.repeat_after_s]:
            del self._alerted[key]
