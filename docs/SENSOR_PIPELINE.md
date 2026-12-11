# NERVE-PS Continuous-Capture Pipeline

Phase 1 of the NERVE-PS hardening track. Replaces the earlier "sniff everything into a
list, then decode, then forward" model — which meant unbounded memory and no telemetry
until capture ended — with a streaming pipeline that runs continuously at **bounded memory**.

```
 capture (1 packet at a time)  →  decode now  →  bounded queue  →  batched forwarder thread  →  collector
   AsyncSniffer(store=False)       app.wire       deque(cap)         size- or interval-triggered
   PcapReader (streaming)                         drop-oldest
```

## Properties

- **Bounded memory.** The queue has a hard cap (`--queue-max`, default 50 000 lines). When
  the collector can't keep up, the sensor drops the *oldest* line and counts it (`dropped`) —
  loss is visible, never silent, and memory is safe.
- **Continuous forwarding.** A forwarder thread drains in batches (`--batch`, default 500)
  triggered by batch size *or* a flush interval (`--flush-interval`, default 2 s), so
  telemetry flows while capture continues.
- **Disk store-and-forward (phase 2).** With `--spool-dir` set, a collector outage spills
  telemetry to a **crash-safe, bounded, FIFO disk spool** (`app/spool.py`) instead of
  dropping it, and it is **replayed in order** when the collector recovers — spool first
  (older), then the in-memory queue. `fsync` durability, bounded disk (drop-oldest when the
  cap is hit, counted), per-segment all-or-nothing, partial-progress persistence with no
  duplicates, and it **survives a sensor restart** (the spool is just files). Without
  `--spool-dir`, a failed batch is re-queued in memory (bounded, drop-oldest).
- **Tenant-tagged.** Batches carry `sensor` / `tenant` / `site`, so collector-side
  multi-tenant routing and isolation apply (see `docs/TENANT_ISOLATION.md`).
- **Read-only.** The sensor only observes; it never transmits to the monitored network.

## Use

```bash
# live SPAN/TAP, stream continuously, with disk store-and-forward for outages (recommended)
sudo ./sensor/nerve-ps --live --iface eth1 --continuous \
     --collector https://cortex.local/api/ingest/telemetry --api-key $NERVE_KEY \
     --tenant RiversideWP --site RiversidePlant \
     --spool-dir /var/lib/nerve-ps/spool --spool-max-mb 1024

# replay a capture through the same streaming path (constant memory on huge PCAPs)
./sensor/nerve-ps capture.pcap --continuous \
     --collector https://cortex.local/api/ingest/telemetry --api-key $NERVE_KEY
```

Live metrics returned/printed: `captured, decoded, non_ot, forwarded, dropped,
forward_errors, queue_depth, protocols, uptime_s`.

## Tested vs. pending

- **Tested** (`test_pipeline.py`, `test_spool.py`): bounded-queue drop-oldest, batching,
  forward failure → re-queue → recover, the live forwarder thread, streaming PCAP decode
  (constant memory), `run_continuous` end-to-end, and the disk spool — outage→spill→recover
  **in order**, partial-progress with **no duplicates**, bounded-disk drop-oldest, and
  **restart replay**.
- **Pending:** a live-NIC soak at production packet rate (needs a span port and capture
  privilege — not available in CI); the throughput/EPS ceiling.

## Next phases (NERVE-PS track)

3. **mTLS uplink** + signed config updates.
4. **Fleet enrolment** + central management.
5. **Appliance image** + secure/measured boot.
