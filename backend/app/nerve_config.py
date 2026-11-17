"""NERVE Cortex(TM) - PROPRIETARY. Proprietary and unpublished work of Sudheer Kumar; patent application in preparation.

Config loader = the single source of truth for the NERVE engine.

Loads the proprietary YAML config tree (config/nerve.config.yaml + includes),
exposes it to the engine as plain Python, and supports hot updates: a person,
`nervectl`, or an LLM (via /api/engine/update) changes a config file, it is
schema-validated, written back, and reload() re-points the engine at it - so one
edit updates detection, response, connectors and the UI together.
"""
from __future__ import annotations
import os
import threading
import yaml

from . import schema

_LOCK = threading.RLock()

HEADER = (
    "# ==============================================================================\n"
    "#  NERVE Cortex(TM) - PROPRIETARY CONFIGURATION\n"
    "#  Proprietary and unpublished work of Sudheer Kumar; patent application in preparation. CONFIDENTIAL.\n"
    "#  Managed section - edited by nervectl / /api/engine/update. Re-validate after\n"
    "#  hand edits with: nervectl validate\n"
    "# ==============================================================================\n\n"
)


def config_dir() -> str:
    env = os.environ.get("NERVE_CONFIG_DIR")
    if env:
        return os.path.abspath(env)
    here = os.path.dirname(__file__)
    return os.path.abspath(os.path.join(here, "..", "..", "config"))


def _read(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def _write(path: str, obj: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(HEADER)
        yaml.safe_dump(obj, f, sort_keys=False, default_flow_style=False,
                       allow_unicode=True, width=100)
    os.replace(tmp, path)


# ----------------------------------------------------------------- state
ROOT: dict = {}
RULES: list = []
PLAYBOOKS: dict = {}          # engine shape: {id: {"name":.., "steps":[[tier,action]]}}
TIER_RULE: list = []
CONNECTORS: list = []         # [[category, name, direction, method, status], ...]
SCENARIOS: dict = {}          # {key: {"name":.., "logs":..}}
SAMPLE_LOGS: str = ""
COMPLIANCE: list = []
CONTROLS: list = []
BRANDING: dict = {}
PRODUCT: dict = {}
ENGINE: dict = {}
SAFETY: dict = {}
FEATURE_FLAGS: dict = {}
LLM_UPDATE: dict = {}
SECURITY: dict = {}           # auth, RBAC, CORS, data-security policy
STORAGE: dict = {}            # persistence backend selection (memory | sql | opensearch)
INGESTION: dict = {}          # streaming ingestion source (off | synthetic | syslog | mqtt | kafka)
PHYSICS: dict = {}            # process-aware physics models (optional include)
INTEL: dict = {}              # threat-intel indicators + actor TTP map (optional include)
SEGMENTATION: dict = {}       # segmentation assurance policy (optional include)
PROTOCOLS: dict = {}          # OT protocol function-code registry (optional include)
PROTOCOL_CATALOG: dict = {}   # protocol recognition catalog (deep+identify+device profiles)
USERS: dict = {}              # local credential store for GUI/API login (optional include)
FIELD_MAP: dict = {}          # real decoder/syslog field-name normalization (optional)
BASELINES: dict = {}          # learned-good baselines for first-seen detection (optional)
_PATHS: dict = {}             # resolved absolute paths of include files


def _inc_path(name: str) -> str:
    return _PATHS[name]


def load() -> None:
    """(Re)load the whole config tree from disk into module state."""
    global ROOT, RULES, PLAYBOOKS, TIER_RULE, CONNECTORS, SCENARIOS, SAMPLE_LOGS
    global COMPLIANCE, CONTROLS, BRANDING, PRODUCT, ENGINE, SAFETY, FEATURE_FLAGS
    global LLM_UPDATE, SECURITY, STORAGE, INGESTION, PHYSICS, INTEL, SEGMENTATION
    global PROTOCOLS, PROTOCOL_CATALOG, USERS, BASELINES, FIELD_MAP, _PATHS
    with _LOCK:
        cdir = config_dir()
        root_path = os.path.join(cdir, "nerve.config.yaml")
        if not os.path.exists(root_path):
            # No config present: leave state empty so data.py seed defaults apply.
            ROOT = {}
            return
        ROOT = _read(root_path)
        inc = ROOT.get("includes", {})
        _PATHS = {k: os.path.join(cdir, v) for k, v in inc.items()}

        RULES = _read(_PATHS["rules"]).get("rules", [])

        pb_doc = _read(_PATHS["playbooks"])
        TIER_RULE = pb_doc.get("safety_tiers", [])
        PLAYBOOKS = {
            pid: {"name": p["name"],
                  "steps": [[s["tier"], s["action"]] for s in p.get("steps", [])]}
            for pid, p in pb_doc.get("playbooks", {}).items()
        }

        plugins = _read(_PATHS["connectors"]).get("plugins", [])
        CONNECTORS = [[p["category"], p["name"], p["direction"], p["method"], p["status"]]
                      for p in plugins]

        SCENARIOS = _read(_PATHS["scenarios"]).get("scenarios", {})
        default = ENGINE_default()
        SAMPLE_LOGS = SCENARIOS.get(default, {}).get("logs", "")

        comp = _read(_PATHS["compliance"])
        COMPLIANCE = comp.get("frameworks", [])
        CONTROLS = comp.get("controls", [])

        BRANDING = ROOT.get("branding", {})
        PRODUCT = ROOT.get("product", {})
        ENGINE = ROOT.get("engine", {})
        SAFETY = ROOT.get("safety", {})
        FEATURE_FLAGS = ROOT.get("feature_flags", {})
        LLM_UPDATE = ROOT.get("llm_update", {})
        SECURITY = ROOT.get("security", {})
        STORAGE = ROOT.get("storage", {})
        INGESTION = ROOT.get("ingestion", {})

        # optional includes (physics models, threat intel) — tolerate absence
        def _opt(name, key):
            p = _PATHS.get(name)
            if p and os.path.exists(p):
                return _read(p).get(key, {}) or {}
            return {}
        PHYSICS = _opt("physics", "physics")
        INTEL = _opt("intel", "intel")
        SEGMENTATION = _opt("segmentation", "segmentation")
        PROTOCOLS = _opt("protocols", "protocols")
        PROTOCOL_CATALOG = _opt("protocol_catalog", "protocol_catalog")
        USERS = _opt("users", "users")
        FIELD_MAP = _opt("field_map", "field_map")
        BASELINES = _opt("baselines", "baselines")


def ENGINE_default() -> str:
    return (ROOT.get("engine", {}) or {}).get("default_scenario", "water-intrusion")


def public_config() -> dict:
    """What the console / clients may read (GET /api/config). No secrets."""
    return {
        "product": PRODUCT,
        "branding": BRANDING,
        "feature_flags": FEATURE_FLAGS,
        "engine": {"detection_engines": ENGINE.get("detection_engines", []),
                   "default_scenario": ENGINE_default(),
                   "correlation_window_hours": ENGINE.get("correlation_window_hours")},
        "safety": SAFETY,
        "security": {"auth_enabled": bool((SECURITY.get("auth", {}) or {}).get("enabled")),
                     "data_residency": (SECURITY.get("data", {}) or {}).get("residency"),
                     "deployment_model": (SECURITY.get("data", {}) or {}).get("deployment_model")},
        "counts": {"rules": len(RULES), "playbooks": len(PLAYBOOKS),
                   "connectors": len(CONNECTORS), "scenarios": len(SCENARIOS),
                   "frameworks": len(COMPLIANCE)},
        "connectors": [{"category": c[0], "name": c[1], "direction": c[2],
                        "method": c[3], "status": c[4]} for c in CONNECTORS],
        "scenarios": [{"key": k, "name": v.get("name")} for k, v in SCENARIOS.items()],
    }


# ----------------------------------------------------------------- updates
class UpdateError(ValueError):
    pass


def _enforce_invariants(target: str, item: dict) -> None:
    """Protected safety invariants. No update — human, CLI, or LLM — may weaken these.

    Enforced on every engine update, independently of schema validation. This is the
    structural guarantee behind the config-driven engine: the ban on controller writes
    and the autonomy ceiling cannot be edited away.
    """
    saf = SAFETY or {}
    cw = str(saf.get("controller_write", "forbidden")).lower()
    max_auto = int(saf.get("max_autonomous_tier", 1))
    protected = (LLM_UPDATE or {}).get("protected", [])
    # 1) an update may not carry or flip a protected field
    for p in protected:
        leaf = p.split(".")[-1]
        if isinstance(item, dict) and leaf in item:
            raise UpdateError(f"protected invariant '{p}' cannot be modified via update")
    # 2) a playbook may not AUTONOMOUSLY run a controller-writing action
    if target == "playbooks":
        writes = ("write", "download", "program", "setpoint", "actuate",
                  "command", "controller", "plc", "rtu", "sis")
        for step in item.get("steps", []) or []:
            tier = step.get("tier")
            action = str(step.get("action", "")).lower()
            if tier is None:
                continue
            if int(tier) > 3:
                raise UpdateError(f"invalid safety tier {tier} (max 3)")
            is_write = any(w in action for w in writes)
            if is_write and int(tier) <= max_auto and cw in ("forbidden", "human", "deny", "block"):
                raise UpdateError(
                    f"protected invariant: a controller-writing action ('{action}') cannot run "
                    f"autonomously at tier {tier} (controller_write={cw}, "
                    f"max_autonomous_tier={max_auto}); it must be tier > {max_auto} for human approval")


def update(target: str, item: dict) -> dict:
    """Validate and persist one new/updated item, then reload.

    This is the mechanism an LLM or automation uses to change the engine.
    Returns {"target", "id", "applied": True}. Raises UpdateError on bad input,
    if the update is not permitted, or if it would weaken a protected invariant.
    """
    with _LOCK:
        pol = LLM_UPDATE or {}
        allowed = pol.get("allowed_targets", ["rules", "playbooks", "connectors", "scenarios"])
        if target not in allowed:
            raise UpdateError(f"target '{target}' is not in allowed_targets {allowed}")
        if pol.get("validate_schema", True):
            try:
                item = schema.validate_item(target, item)
            except Exception as e:  # noqa: BLE001
                raise UpdateError(f"schema validation failed: {e}") from e

        _enforce_invariants(target, item)   # protected safety invariants — cannot be weakened

        if target == "rules":
            _upsert_list(_PATHS["rules"], "rules", item, key="id")
            ident = item["id"]
        elif target == "connectors":
            _upsert_list(_PATHS["connectors"], "plugins", item, key="name")
            ident = item["name"]
        elif target == "scenarios":
            doc = _read(_PATHS["scenarios"])
            doc.setdefault("scenarios", {})[item["key"]] = {"name": item["name"], "logs": item["logs"]}
            _write(_PATHS["scenarios"], doc)
            ident = item["key"]
        elif target == "playbooks":
            doc = _read(_PATHS["playbooks"])
            doc.setdefault("playbooks", {})[item["id"]] = {
                "name": item["name"], "steps": item["steps"]}
            _write(_PATHS["playbooks"], doc)
            ident = item["id"]
        else:
            raise UpdateError(f"unsupported target '{target}'")

        load()  # hot reload so the engine sees it immediately
        return {"target": target, "id": ident, "applied": True}


def _upsert_list(path: str, key_name: str, item: dict, key: str) -> None:
    doc = _read(path)
    arr = doc.setdefault(key_name, [])
    for i, existing in enumerate(arr):
        if existing.get(key) == item.get(key):
            arr[i] = item
            break
    else:
        arr.append(item)
    _write(path, doc)


# load on import so `from . import nerve_config` is ready to use
load()
