# Tenant Isolation (MSSP)

How RAT Flea Cortex keeps one customer's data from reaching another — the question an
MSSP security review asks first. Isolation is enforced at **two layers**, so a bug in one
is not a breach.

## Layer 1 — Application (always on)

Every principal carries a **tenant grant** (`NERVE_API_KEYS="key:role:TenantA|TenantB"` or
`*`; JWTs may carry a `tenants` claim). The server derives scope from the *authenticated
principal*, never from a client-supplied value:

- `GET /api/search`, `/api/siem/*` are confined to the caller's granted tenants.
- An explicit cross-tenant query (`?tenant=Other`) is **refused with 403**, not silently
  answered, and the attempt is audited.
- `POST /api/ingest/telemetry` refuses to write to a tenant the key isn't granted.
- Tenant enumeration (`/api/siem/tenants|sources|stats`) only returns the caller's tenants.
- Every tenant data access is written to the audit trail.

Tested in `backend/tests/test_siem.py` (unit + API 403 paths).

## Layer 2 — Storage (OpenSearch backend)

With `OPENSEARCH_URL` set, each tenant's data lives in its **own physical index**
`ratflea-siem-<tenant>` (name sanitised for OpenSearch). This means:

- A query runs **only against the indices for the tenants the caller is granted** — there
  is no shared index a filter bug could leak across. Unrestricted admins use the
  `ratflea-siem-*` wildcard; a scoped caller gets an explicit, comma-separated index list.
- **Right-to-erasure is a physical delete:** `DELETE /api/siem/tenant/{t}` drops the whole
  index, not a filtered `delete_by_query`.
- Writes are routed by tenant at ingest; indices are created on first use with a fixed mapping.

Tested in `test_siem.py`: index-name routing/sanitisation, that a scoped search targets
*only* the granted index, and that purge deletes the index.

> The in-memory backend (no OpenSearch) isolates **logically** by tenant key within one
> process — appropriate for single-tenant / single-analyst / edge use. Physical isolation
> is the OpenSearch path, which is what MSSP/multi-site deployments should run.

## Cluster hardening (operator-configured)

These are OpenSearch-cluster settings, documented here because they complete the control
set a regulated MSSP needs; they are configured on the cluster, not in app code:

1. **Encryption at rest** — enable node/volume encryption (or dm-crypt/LUKS on the data
   volumes). Per-index key separation if your storage tier supports it.
2. **Document/field-level security** — with the OpenSearch Security plugin, bind each
   tenant's API/service role to its `ratflea-siem-<tenant>` index pattern so the cluster
   *also* enforces the boundary, independent of the app.
3. **Per-tenant snapshots & retention** — snapshot policies per index for per-customer
   backup/retention SLAs.
4. **TLS everywhere** — node-to-node and client-to-cluster; the app bypasses any web proxy
   for this internal traffic.

## Status

- Layers 1 & 2: **implemented and tested** (contract/behaviour; live-cluster soak pending
  in staging — see `docs/CAPABILITY_STATUS.md`).
- Cluster hardening: **operator responsibility**, documented above; ship a hardened
  reference `opensearch.yml` + role mapping as the next artifact.
