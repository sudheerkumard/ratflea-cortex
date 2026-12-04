# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""Streaming ingestion tests: HTTP push, SSE, status, and the syslog UDP source."""
import socket
import time

from fastapi.testclient import TestClient

from app.main import app
from app import ingest, data

client = TestClient(app)


def _a_live_line():
    # take a real line from a scenario and re-timestamp it to "now"
    logs = next(iter(data.SCENARIOS.values()))["logs"]
    return ingest.retime(logs.splitlines()[0])


def test_push_ingests_and_updates_live_state():
    before = ingest.HUB.stats["received"]
    r = client.post("/api/stream/push", json={"lines": _a_live_line()})
    assert r.status_code == 200
    body = r.json()
    assert body["ingested"] == 1
    assert ingest.HUB.stats["received"] == before + 1
    # status reflects live mode
    st = client.get("/api/stream/status").json()
    assert st["window"] >= 1


def test_push_multiple_lines():
    logs = next(iter(data.SCENARIOS.values()))["logs"].splitlines()[:3]
    payload = "\n".join(ingest.retime(l) for l in logs if l.strip())
    r = client.post("/api/stream/push", json={"lines": payload})
    assert r.json()["ingested"] >= 1


def test_sse_hub_publishes_to_subscriber():
    """Test the SSE generator + hub directly (no infinite HTTP stream to hang on)."""
    import asyncio

    async def go():
        ingest.HUB.attach_loop(asyncio.get_running_loop())
        ingest.HUB.recent.clear()                  # isolate: ignore any replay buffered by other tests
        gen = ingest.HUB.sse()
        await gen.__anext__()                      # 'retry:' preamble (registers subscriber)
        ingest.HUB.publish({"type": "event", "summary": "unit-probe"})
        got = False
        for _ in range(12):
            msg = await asyncio.wait_for(gen.__anext__(), 2)
            if "unit-probe" in msg:
                got = True
                break
        await gen.aclose()
        return got

    assert asyncio.run(go())


def test_syslog_udp_source_delivers_lines():
    received = []
    src = ingest.SyslogUDPSource(lambda line, s: received.append(line), host="127.0.0.1", port=55141)
    src.start()
    time.sleep(0.3)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(_a_live_line().encode(), ("127.0.0.1", 55141))
    time.sleep(0.4)
    src.stop()
    s.close()
    assert received and "=" in received[0]


def test_start_off_is_noop():
    assert ingest.start({"source": "off"}, lambda *a: None) == "off"
