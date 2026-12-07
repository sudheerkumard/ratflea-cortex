# Agentic Investigation Pipeline

The six-agent investigation architecture, built as a **real pipeline over the engine's
own output** — flag-gated, air-gapped by default, and with the controller-write ban
enforced in code *outside* any LLM.

> Status: **T2 — implemented, not yet independently validated.** The deterministic
> pipeline and the safety enforcement are tested (`backend/tests/test_agents.py`); the
> LLM-assisted path is implemented but not yet validated against a live local model.
> See `docs/CAPABILITY_STATUS.md`.

## The agents

| Agent | Mode today | What it does |
|---|---|---|
| **Detection** | deterministic | Alerts by engine/severity + ATT&CK-ICS techniques, from the engine result |
| **Correlation** | deterministic | Incident, kill-chain phases reached, attack-path length, assets/entities |
| **Threat-Intel** | deterministic | Dominant ICS tactic, sector, actor groups to watch |
| **Process-Safety** | deterministic | Flags activity touching SIS / interlocks / safe-range / controllers |
| **Investigation** | deterministic → LLM when configured | Evidence-backed narrative + proposed next steps (reuses `app.agent`; a local LLM writes a richer narrative when enabled) |
| **Response-Orchestrator** | deterministic (safety) | Dispositions every proposed action — see below |

## The safety boundary (the important part)

The LLM — or any agent — can only **propose**. The Response Orchestrator runs every
proposed action through `agents.SafetyPolicy` in deterministic code and assigns:

- **`blocked_by_safety_invariant`** — any controller write, program/firmware download,
  run/stop change, physical actuation, or safety-function disable/bypass. Blocked
  regardless of the proposing agent, the claimed tier, or what an LLM "decided".
- **`requires_human_approval`** — Tier-2/3 actions, and anything whose intent isn't
  recognised as a safe advisory action (fail-safe).
- **`advisory_auto_eligible`** — IT-side/boundary actions only (ticket, notify, isolate
  on IT, segment, capture) — still surfaced as a recommendation, never an OT write.

`executable` is **always false**. The product proposes; it does not write to controllers.
`tests/test_agents.py` proves a hostile LLM returning "write setpoint 0 to PLC" and
"disable the SIS interlock" is blocked while a benign "raise a ticket" passes.

## Enabling it

Flag-gated behind the `agentic` Enterprise feature (Community sees a teaser):

```bash
NERVE_EDITION=Enterprise         # turn the pipeline on
```

The LLM is **off unless you point it at your own endpoint** (air-gapped by default). The
client speaks the OpenAI-compatible `/v1/chat/completions` API, so **any robust self-hosted
runtime works** — you are not tied to Ollama:

| `NERVE_LLM_PROVIDER` | Runtime | When to pick it |
|---|---|---|
| `vllm` | **vLLM** | **Recommended** — production-grade throughput, batching, GPU-efficient |
| `nim` | **NVIDIA NIM** | NVIDIA GPU estates / enterprise support |
| `tgi` | HF Text Generation Inference | HuggingFace-centric stacks |
| `llamacpp` | llama.cpp server | **Smallest air-gap footprint** (CPU / edge appliance) |
| `localai` / `lmstudio` | LocalAI / LM Studio | Lightweight on-prem / workstation |
| `ollama` | Ollama | Quick local trials |
| `openai` | OpenAI / Azure OpenAI | Cloud — **not air-gapped** (flagged as such) |

```bash
# Example: vLLM in the OT DMZ (recommended)
NERVE_LLM_PROVIDER=vllm
NERVE_LLM_URL=http://vllm:8000            # base URL; /v1/chat/completions is appended
NERVE_LLM_MODEL=meta-llama/Llama-3.1-8B-Instruct
# NERVE_LLM_KEY=...                        # only if your endpoint requires a token
```

With `NERVE_LLM_URL` unset, nothing leaves your boundary and the Investigation agent uses
its deterministic narrative. Internal inference traffic **bypasses any web proxy** (a
self-hosted model is not an internet destination). Evidence is always passed to the model
as untrusted **data** inside an `<evidence>` block, never as instructions (log-field
prompt-injection defence).

## API

- `GET /api/agents` — pipeline + per-agent mode + LLM/air-gap status (gated)
- `POST /api/agents/investigate` `{incident_id?, question?}` — run the pipeline; returns
  the per-agent output, the narrative, and every action with its safety disposition
  (analyst role; audited)

## What is validated

- The **integration contract** is tested live over HTTP against an OpenAI-compatible
  server (`tests/test_llm_integration.py`): endpoint path, evidence wrapping, auth header,
  URL normalisation, and that a hostile model response received over the wire is still
  blocked by the Response Orchestrator. Because vLLM / NIM / TGI / llama.cpp / LocalAI /
  LM Studio / Ollama all share this contract, the wiring works against any of them.

## Honest limitations / next

1. **Model quality** is not validated — CI proves the plumbing and the safety boundary,
   not that a given model investigates *well*. Point it at your chosen model and evaluate.
2. Only the Investigation agent is LLM-capable so far; the other five are deterministic by
   design (and that is a feature for air-gap, not a gap).
3. No console view yet — surfaced via the API; the copilot view wiring is the next step.
4. Grounding is structural (evidence block + deterministic fallback); a citation-faithfulness
   check on LLM output is a future hardening step.
