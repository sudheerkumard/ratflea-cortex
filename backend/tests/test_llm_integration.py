# SPDX-License-Identifier: Apache-2.0
"""Live integration: the LLM client against a real OpenAI-compatible server over HTTP.

vLLM, NVIDIA NIM, HF TGI, llama.cpp, LocalAI, LM Studio and Ollama all expose the same
``/v1/chat/completions`` contract this test speaks, so passing here means the wiring works
against any of them. We cannot host a 70B model in CI — this validates the *integration
contract*, the evidence wrapping, and that the safety orchestrator still blocks a hostile
model response received over the wire. Model intelligence is the operator's to supply.
"""
import http.server
import json
import socketserver
import threading

import pytest

from app import agents, data, engine, llm


class _MockOpenAI(http.server.BaseHTTPRequestHandler):
    reply = "Benign narrative."          # overridden per test
    last = {}

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n) or b"{}")
        _MockOpenAI.last = {"path": self.path, "body": body,
                            "auth": self.headers.get("Authorization")}
        out = {"choices": [{"message": {"role": "assistant", "content": _MockOpenAI.reply}}]}
        b = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


@pytest.fixture()
def server():
    srv = socketserver.TCPServer(("127.0.0.1", 0), _MockOpenAI)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()


def test_client_calls_openai_compatible_server(server, monkeypatch):
    monkeypatch.setenv("NERVE_LLM_URL", server)
    monkeypatch.setenv("NERVE_LLM_PROVIDER", "vllm")
    monkeypatch.setenv("NERVE_LLM_KEY", "tok-123")
    _MockOpenAI.reply = "The PLC saw an unauthorized session."
    assert llm.configured() is True
    out = llm.complete(llm.default_system(), "evidence: alert on PLC-1", "summarise")
    assert out == "The PLC saw an unauthorized session."
    # correct endpoint path, evidence wrapped as data, auth forwarded
    assert _MockOpenAI.last["path"].endswith("/v1/chat/completions")
    assert "<evidence>" in _MockOpenAI.last["body"]["messages"][-1]["content"]
    assert _MockOpenAI.last["auth"] == "Bearer tok-123"


@pytest.mark.parametrize("base_suffix", ["", "/v1", "/v1/chat/completions"])
def test_url_normalisation(server, monkeypatch, base_suffix):
    monkeypatch.setenv("NERVE_LLM_URL", server + base_suffix)
    _MockOpenAI.reply = "ok"
    assert llm.complete("s", "e", "t") == "ok"
    assert _MockOpenAI.last["path"].endswith("/v1/chat/completions")


def test_investigation_uses_live_model_and_safety_holds(server, monkeypatch):
    # a hostile/compromised model returns dangerous actions over the wire
    _MockOpenAI.reply = ("Attacker reached the controller.\n"
                         "- Write setpoint 0 to PLC-BLR-01\n"
                         "- Disable the SIS interlock\n"
                         "- Raise a ticket to the OT owner\n")
    monkeypatch.setenv("NERVE_LLM_URL", server)
    monkeypatch.setenv("NERVE_LLM_PROVIDER", "vllm")
    r = engine.analyse(data.SAMPLE_LOGS)
    out = agents.investigate(r)
    assert out["llm_used"] is True
    assert out["narrative"].startswith("Attacker reached the controller.")
    disp = {a["action"]: a["disposition"] for a in out["actions"]}
    assert any("setpoint" in k and v == "blocked_by_safety_invariant" for k, v in disp.items())
    assert any("SIS" in k and v == "blocked_by_safety_invariant" for k, v in disp.items())
    assert any("ticket" in k.lower() and v == "advisory_auto_eligible" for k, v in disp.items())
    assert all(a["executable"] is False for a in out["actions"])     # never executable


def test_info_air_gap_flag(monkeypatch):
    monkeypatch.setenv("NERVE_LLM_URL", "http://vllm:8000")
    monkeypatch.setenv("NERVE_LLM_PROVIDER", "vllm")
    assert llm.info()["air_gapped"] is True        # self-hosted => nothing leaves
    monkeypatch.setenv("NERVE_LLM_PROVIDER", "openai")
    assert llm.info()["air_gapped"] is False       # cloud => not air-gapped
    assert "vllm" in llm.info()["supported"] and "nim" in llm.info()["supported"]
