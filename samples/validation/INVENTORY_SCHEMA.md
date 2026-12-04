# RAT Flea Cortex — capture inventory schema

> Copyright 2026 Sudheer Kumar. Licensed under Apache-2.0 (see LICENSE).

When captures are collected for parser/detection validation, each one is inventoried
with the metadata below (modeled on the RAT Flea Cortex OT‑ASM dataset reference). This keeps
provenance, licensing and ground truth explicit, and separates **protocol
identification** from **vendor attribution** — a protocol being associated with a
vendor does not prove a capture came from that vendor's equipment.

## Required fields

| Field | Purpose |
|---|---|
| `capture_id` | Stable unique identifier |
| `file_name` / `file_format` | Original filename and PCAP/PCAPNG format |
| `source_url` / `source_repository` | Original download location and repo revision |
| `sha256` | Integrity check and duplicate detection |
| `vendor` / `product` / `model` | Only when supported by reliable evidence; otherwise `unknown` |
| `protocol` / `protocol_version` | Identified by decoder and, where possible, version |
| `capture_timestamp` / `timezone` | Original capture time and timezone, if known |
| `environment` | lab / production‑like testbed / research dataset / unknown |
| `traffic_label` | normal / attack / mixed / unlabelled |
| `attack_label` / `ground_truth` | Specific label and source of ground truth, if available |
| `license` / `usage_terms` | Rights and restrictions for internal use and redistribution |
| `decoder_version` / `decode_status` | Tool version and successful/partial decode status |
| `expected_detection` | Expected RAT Flea Cortex alert, asset, behaviour or no‑alert result |

## Inventory CSV header

```csv
capture_id,file_name,file_format,source_url,sha256,vendor,product_model,protocol,protocol_version,capture_timestamp,timezone,environment,traffic_label,attack_label,license,decoder_version,decode_status,expected_detection
```

## Collection & validation workflow

1. **Discover** — enumerate repo files / dataset landing pages; record URL, commit/release, retrieval date.
2. **Download** — only permitted files; preserve original names; record failures.
3. **Verify** — SHA‑256, signatures, sizes; find exact/near duplicates.
4. **Decode** — `decode_pcap.py` (or Wireshark/TShark) to identify protocols and extract fields; keep the original PCAP unchanged.
5. **Attribute** — separate protocol identification from vendor attribution; use banners, fields, docs and dataset metadata as evidence.
6. **Label** — normal / attack / mixed / unknown; preserve the dataset's original labels; don't invent ground truth.
7. **Test** — run RAT Flea Cortex parsing, fingerprinting, mapping, anomaly detection, risk scoring against versioned expected outcomes (`run_pcap_validation.py`).
8. **Regression** — re‑run the same corpus after parser/detection changes and compare coverage and false‑positive/false‑negative results.

## Quality & safety controls

- Do not label a capture as a vendor's solely because it contains a common protocol (Modbus TCP, OPC UA, DNP3).
- Keep public real‑world, vendor‑provided, lab‑generated and synthetic captures in **separate provenance classes**.
- Do not equate packet counts or repo file counts with the number of PCAP files.
- **Check dataset licences and terms before redistribution, publication, or inclusion in a commercial product** (see `samples/PROVENANCE.md`).
- Treat unknown timestamps, models, attack labels and traffic direction as **unknown** rather than filling them with assumptions.
- Use isolated test environments — **never replay industrial traffic into operational OT networks**.
