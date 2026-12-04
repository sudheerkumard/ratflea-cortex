# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — Community Edition (Apache-2.0).

Streaming ingestion — run RAT Flea Cortex on live feeds, not just scenario replays.

Source adapters deliver raw log lines to a handler (provided by main.py) which runs
them through the real detection engine, persists to the storage tier, and publishes
new events/alerts to the StreamHub. The console subscribes over SSE (`/api/stream`)
and shows the live pulse.

Sources (select via `ingestion.source` or env NERVE_INGEST):
  off        - no live source (default; uses loaded scenarios)
  synthetic  - built-in generator (re-timestamps scenario telemetry as "now")
  syslog     - UDP syslog listener (stdlib; no extra deps)
  mqtt       - MQTT broker subscription (needs paho-mqtt)
  kafka      - Kafka topic consumer (needs kafka-python)
HTTP push (`POST /api/stream/push`) works regardless of the configured source — any
syslog forwarder, Kafka/MQTT bridge, or HEC-style shipper can post lines to it.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import socket
import threading
from collections import deque
from datetime import datetime, timezone

log = logging.getLogger("nerve.ingest")


def _now_ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def retime(raw: str) -> str:
    """Replace the leading timestamp token with 'now' so streamed demo lines sort live."""
    return re.sub(r"^\S+", _now_ts(), raw, count=1)


# --------------------------------------------------------------------------- hub
class StreamHub:
    def __init__(self, maxlen: int = 400):
        self.recent: deque = deque(maxlen=maxlen)   # replay buffer for new subscribers
        self.subs: set = set()                      # asyncio.Queue per SSE client
        self.loop = None                            # event loop (set at app startup)
        self.stats = {"source": "off", "received": 0, "alerts": 0,
                      "running": False, "started": None, "subscribers": 0}

    def attach_loop(self, loop):
        self.loop = loop

    def publish(self, msg: dict):
        """Thread-safe: fan a message out to all SSE subscribers."""
        self.recent.append(msg)
        loop = self.loop
        if loop is None:
            return
        for q in list(self.subs):
            try:
                loop.call_soon_threadsafe(q.put_nowait, msg)
            except Exception:
                pass

    async def sse(self):
        q: asyncio.Queue = asyncio.Queue(maxsize=200)
        self.subs.add(q)
        self.stats["subscribers"] = len(self.subs)
        try:
            yield "retry: 3000\n\n"
            for m in list(self.recent)[-20:]:
                yield f"data: {json.dumps(m)}\n\n"
            while True:
                try:
                    m = await asyncio.wait_for(q.get(), timeout=15)
                    yield f"data: {json.dumps(m)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            self.subs.discard(q)
            self.stats["subscribers"] = len(self.subs)


HUB = StreamHub()


# --------------------------------------------------------------------------- sources
class _Source(threading.Thread):
    name = "base"

    def __init__(self, handler):
        super().__init__(daemon=True)
        self.handler = handler
        self._stop = threading.Event()

    def stop(self):
        self._stop.set()


class SyntheticSource(_Source):
    name = "synthetic"

    def __init__(self, handler, lines, interval=2.5):
        super().__init__(handler)
        self.lines = [l for l in lines if l.strip()]
        self.interval = interval

    def run(self):
        i = 0
        log.info("synthetic ingestion started (%s lines, %.1fs)", len(self.lines), self.interval)
        while not self._stop.is_set():
            if self.lines:
                self.handler(retime(self.lines[i % len(self.lines)]), "synthetic")
                i += 1
            self._stop.wait(self.interval)


class SyslogUDPSource(_Source):
    name = "syslog"

    def __init__(self, handler, host="0.0.0.0", port=5514):
        super().__init__(handler)
        self.host, self.port = host, port

    def run(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((self.host, self.port))
        except OSError as e:
            log.warning("syslog bind %s:%s failed (%s)", self.host, self.port, e)
            return
        s.settimeout(1.0)
        log.info("syslog UDP listening on %s:%s", self.host, self.port)
        while not self._stop.is_set():
            try:
                data, _ = s.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            for line in data.decode("utf-8", "replace").splitlines():
                if line.strip():
                    self.handler(line.strip(), "syslog")
        s.close()


class MQTTSource(_Source):
    name = "mqtt"

    def __init__(self, handler, url, topic="nerve/#"):
        super().__init__(handler)
        self.url, self.topic = url, topic

    def run(self):
        try:
            import paho.mqtt.client as mqtt
        except Exception as e:  # noqa: BLE001
            log.warning("MQTT source needs paho-mqtt (%s)", e)
            return
        host, _, port = self.url.partition(":")
        client = mqtt.Client()
        client.on_message = lambda cl, u, m: self.handler(
            m.payload.decode("utf-8", "replace").strip(), "mqtt")
        try:
            client.connect(host, int(port or 1883), 30)
        except Exception as e:  # noqa: BLE001
            log.warning("MQTT connect failed (%s)", e)
            return
        client.subscribe(self.topic)
        client.loop_start()
        log.info("MQTT subscribed to %s on %s", self.topic, self.url)
        while not self._stop.is_set():
            self._stop.wait(1)
        client.loop_stop()


class KafkaSource(_Source):
    name = "kafka"

    def __init__(self, handler, brokers, topic="nerve-logs"):
        super().__init__(handler)
        self.brokers, self.topic = brokers, topic

    def run(self):
        try:
            from kafka import KafkaConsumer
        except Exception as e:  # noqa: BLE001
            log.warning("Kafka source needs kafka-python (%s)", e)
            return
        try:
            cons = KafkaConsumer(self.topic, bootstrap_servers=self.brokers.split(","),
                                 consumer_timeout_ms=1000, auto_offset_reset="latest")
        except Exception as e:  # noqa: BLE001
            log.warning("Kafka connect failed (%s)", e)
            return
        log.info("Kafka consuming %s from %s", self.topic, self.brokers)
        while not self._stop.is_set():
            for msg in cons:
                if self._stop.is_set():
                    break
                self.handler(msg.value.decode("utf-8", "replace").strip(), "kafka")


_RUNNING: list = []


def start(cfg: dict, handler) -> str:
    """Start the configured ingestion source. Returns the active source name."""
    mode = (os.environ.get("NERVE_INGEST") or cfg.get("source") or "off").lower()
    HUB.stats["source"] = mode
    src = None
    if mode in ("off", "none", ""):
        return "off"
    if mode in ("synthetic", "demo"):
        interval = float(os.environ.get("NERVE_INGEST_INTERVAL", cfg.get("interval", 2.5)))
        src = SyntheticSource(handler, cfg.get("_demo_lines", []), interval)
    elif mode == "syslog":
        port = int(os.environ.get("NERVE_SYSLOG_PORT", cfg.get("port", 5514)))
        src = SyslogUDPSource(handler, cfg.get("bind", "0.0.0.0"), port)
    elif mode == "mqtt":
        src = MQTTSource(handler, os.environ.get("MQTT_URL", cfg.get("url", "localhost:1883")),
                         cfg.get("topic", "nerve/#"))
    elif mode == "kafka":
        src = KafkaSource(handler, os.environ.get("KAFKA_BROKERS", cfg.get("brokers", "localhost:9092")),
                          cfg.get("topic", "nerve-logs"))
    else:
        log.warning("unknown ingestion source '%s'", mode)
        return "off"
    src.start()
    _RUNNING.append(src)
    HUB.stats.update(running=True, started=datetime.now(timezone.utc).isoformat())
    return mode


def stop_all():
    for s in _RUNNING:
        try:
            s.stop()
        except Exception:
            pass
    _RUNNING.clear()
    HUB.stats["running"] = False
