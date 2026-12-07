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
- **Resilience seam.** If the collector call fails, the batch is re-queued at the front to
  retry next cycle (counted as `forward_errors`) — this is exactly where phase-2 **disk
  store-and-forward** slots in (persist the queue instead of dropping under a long outage).
- **Tenant-tagged.** Batches carry `sensor` / `tenant` / `site`, so collector-side
  multi-tenant routing and isolation apply (see `docs/TENANT_ISOLATION.md`).
- **Read-only.** The sensor only observes; it never transmits to the monitored network.

## Use

```bash
# live SPAN/TAP, stream continuously to the collector (recommended)
sudo ./sensor/nerve-ps --live --iface eth1 --continuous \
     --collector https://cortex.local/api/ingest/telemetry --api-key $NERVE_KEY \
     --tenant RiversideWP --site RiversidePlant

# replay a capture through the same streaming path (constant memory on huge PCAPs)
./sensor/nerve-ps capture.pcap --continuous \
     --collector https://cortex.local/api/ingest/telemetry --api-key $NERVE_KEY
```

Live metrics returned/printed: `captured, decoded, non_ot, forwarded, dropped,
forward_errors, queue_depth, protocols, uptime_s`.

## Tested vs. pending

- **Tested** (`backend/tests/test_pipeline.py`): bounded-queue drop-oldest, batching, forward
  failure → re-queue → recover, the live forwarder thread draining while running, streaming
  PCAP decode (constant memory), and `sensor.run_continuous` end-to-end (PCAP → collector sink).
- **Pending:** a live-NIC soak at production packet rate (needs a span port and capture
  privilege — not available in CI); throughput/EPS ceiling; the phase-2 disk store-and-forward.

## Next phases (NERVE-PS track)

2. **Disk store-and-forward** at the re-queue seam (survive collector outages without loss).
3. **mTLS uplink** + signed config updates.
4. **Fleet enrolment** + central management.
5. **Appliance image** + secure/measured boot.
