# SPDX-License-Identifier: Apache-2.0
"""SIEM index tests — in-memory backend behaviour + OpenSearch backend contract.

The OpenSearch backend is exercised against a fake client that captures the
request bodies and returns canned OpenSearch responses. That proves the query
translation and aggregation parsing are correct against OpenSearch's contract
WITHOUT needing a live cluster (none is reachable in CI). Live-cluster
integration is validated separately in a staging environment.
"""
import time
import importlib

import app.siem as siem


# --------------------------------------------------------------------------- in-memory
def _mem():
    be = siem._MemBackend()
    now = time.time()
    ev = [
        {"id": "e1", "t": now, "source": "modbus", "summary": "write single coil",
         "host": "PLC-1", "f": {"proto": "modbus", "src": "10.0.0.9", "dst": "10.0.1.5"}},
        {"id": "e2", "t": now, "source": "dnp3", "summary": "integrity poll",
         "host": "RTU-2", "f": {"proto": "dnp3", "src": "10.0.0.3"}},
    ]
    al = [{"id": "a1", "t": now, "rule": {"name": "Unauthorized write", "sev": "Critical",
           "domain": "ot"}, "ents": ["host:PLC-1"], "detail": "coil forced", "score": 88}]
    be.record(ev, al, tenant="Riverside", site="Riverside", source="nerve-ps")
    be.record(ev[:1], [], tenant="Lakeside", site="Lakeside", source="syslog")
    return be


def test_mem_record_and_stats():
    be = _mem()
    s = be.stats()
    assert s["indexed"] == 4 and s["events"] == 3 and s["alerts"] == 1 and s["tenants"] == 2
    assert s["backend"] == "memory"


def test_mem_field_query():
    be = _mem()
    assert be.search("proto=modbus", None, None, 200)["total"] == 2
    assert be.search("proto=dnp3", None, None, 200)["total"] == 1
    assert be.search("severity=critical", None, None, 200)["total"] == 1


def test_mem_negation_and_numeric():
    be = _mem()
    assert be.search("severity!=info", None, None, 200)["total"] == 1          # only the alert
    assert be.search("score>=80", None, None, 200)["total"] == 1
    assert be.search("score>=90", None, None, 200)["total"] == 0


def test_mem_free_text_and_scope():
    be = _mem()
    assert be.search("coil", None, None, 200)["total"] == 3                     # 2 events + 1 alert
    assert be.search("", "Lakeside", None, 200)["total"] == 1                   # tenant-scoped
    assert be.search("", "Riverside", None, 200)["total"] == 3


def test_mem_severity_breakdown_and_tenants():
    be = _mem()
    res = be.search("", None, None, 200)
    assert res["by_severity"].get("critical") == 1
    assert {t["tenant"] for t in be.tenants()} == {"Riverside", "Lakeside"}
    assert {s["source"] for s in be.sources()} == {"nerve-ps", "syslog"}


# --------------------------------------------------------------------------- opensearch contract
class _FakeOS:
    """Minimal fake of the opensearch-py client: records calls, returns canned data."""
    def __init__(self):
        self.indexed = []
        self.last_search_body = None
        self.indices = self
        self._exists = False

    # indices.*
    def exists(self, index):
        return self._exists

    def create(self, index, body=None, ignore=None):
        self._exists = True

    def refresh(self, index=None):
        pass

    # client.*
    def ping(self):
        return True

    def count(self, index=None):
        return {"count": len(self.indexed)}

    def search(self, index=None, body=None, size=None, track_total_hits=None):
        self.last_search_body = body
        return {
            "hits": {"total": {"value": 2},
                     "hits": [{"_source": {"kind": "alert", "severity": "critical",
                                           "summary": "Unauthorized write", "t": 1.0}},
                              {"_source": {"kind": "event", "severity": "info",
                                           "summary": "write single coil", "t": 0.9}}]},
            "aggregations": {
                "by_sev": {"buckets": [{"key": "critical", "doc_count": 1},
                                       {"key": "info", "doc_count": 1}]},
                "tenants": {"buckets": [{"key": "Riverside", "doc_count": 3,
                                         "sites": {"buckets": [{"key": "Riverside"}]},
                                         "last": {"value": 1.0}}]},
                "src": {"buckets": [{"key": {"tenant": "Riverside", "source": "nerve-ps"},
                                     "doc_count": 3, "last": {"value": 1.0}}]},
                "kinds": {"buckets": [{"key": "event", "doc_count": 3},
                                      {"key": "alert", "doc_count": 1}]},
                "tenants_card": {"value": 1},
                "earliest": {"value": 0.9}, "latest": {"value": 1.0},
            },
        }


def _os_backend(monkeypatch):
    be = siem._OSBackend.__new__(siem._OSBackend)   # bypass real OpenSearch() constructor
    be.index = "ratflea-siem-test"
    be.client = _FakeOS()
    return be


def test_os_query_translation(monkeypatch):
    be = _os_backend(monkeypatch)
    preds, free, since = siem._parse("proto=modbus severity!=info score>=50 last=24h tenant=acme coil")
    q = be._build_query(preds, free, since, siem._scope_of(preds, None))
    must = q["bool"]["must"]
    must_not = q["bool"]["must_not"]
    # wildcard (contains) for =, range for numeric, multi_match for free term, tenant scope, time
    assert any(m.get("wildcard", {}).get("proto") for m in must)
    assert any(m.get("range", {}).get("score") for m in must)
    assert any(m.get("range", {}).get("t") for m in must)
    assert any(m.get("multi_match") for m in must)
    assert any("should" in m.get("bool", {}) for m in must)             # tenant OR site
    assert any(mn.get("wildcard", {}).get("severity") for mn in must_not)


def test_os_search_parsing(monkeypatch):
    be = _os_backend(monkeypatch)
    res = be.search("severity=critical", None, None, 200)
    assert res["backend"] == "opensearch"
    assert res["by_severity"] == {"critical": 1, "info": 1}
    assert res["matched"] == 2
    assert len(res["results"]) == 2
    assert be.client.last_search_body["sort"] == [{"t": "desc"}]


def test_os_tenants_sources_stats(monkeypatch):
    be = _os_backend(monkeypatch)
    ten = be.tenants()
    assert ten and ten[0]["tenant"] == "Riverside" and ten[0]["events"] == 3
    src = be.sources()
    assert src and src[0]["source"] == "nerve-ps"
    st = be.stats()
    assert st["backend"] == "opensearch" and st["events"] == 3 and st["alerts"] == 1


def test_os_record_bulk(monkeypatch):
    be = _os_backend(monkeypatch)
    captured = {}

    def fake_bulk(client, actions):
        captured["n"] = len(actions)
        captured["has_blob"] = all("blob" in a["_source"] for a in actions)

    import opensearchpy.helpers as helpers
    monkeypatch.setattr(helpers, "bulk", fake_bulk)
    n = be.record([{"id": "e1", "t": time.time(), "source": "modbus", "summary": "x",
                    "f": {"proto": "modbus"}}], [], tenant="acme", site="acme", source="s")
    assert n == 1 and captured["n"] == 1 and captured["has_blob"] is True
