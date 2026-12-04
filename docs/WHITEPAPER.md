<div class="foreword">
<h2 class="fwh">Foreword</h2>
<p>Operational technology no longer sits safely behind an air gap. The systems that move trains, treat
water, distribute power and run factories are now connected, targeted, and — too often — defended with
tools that were never built for them. The industry has become very good at <em>seeing</em> attacks on the
plant floor. It remains dangerously poor at <em>safely acting</em> on what it sees.</p>
<p>RAT Flea Cortex was built to close that gap without ever compromising the one thing that matters most in an
industrial environment: safety. Its defining idea is simple to state and hard to engineer — an engine that
a human or an AI can extend continuously, wrapped by a set of safety guarantees that <strong>no update can
weaken.</strong> This paper explains how that works, where the platform is strong, and — just as important —
what it does not do.</p>
<p>This edition reflects the platform at <strong>version 1.11.0</strong>: a two-tier <strong>protocol
recognition catalog</strong> (812 recognized — 19 deep-DPI + identification + device profiles), the native
<strong>NERVE-PS passive sensor</strong> (GA), live <strong>STIX/TAXII &amp; MISP</strong> threat-intel feed
loaders, <strong>hot + object-store cold storage tiering</strong>, config-driven physics models, sensor-agnostic ingestion,
natural-language hunting, guided onboarding, mapped compliance evidence, production-grade observability and
<strong>Segmentation Assurance</strong> — all
shipped and tested. We have tried to write the document we would want to receive as a buyer: evidence before
claims, sourced statistics, honest limitations, real screenshots, and diagrams that show the mechanism rather
than a marketing shape.</p>
<p class="fwsig">Sudheer Kumar<br><span>Security Architect · RAT Flea Cortex Platform · www.nervesecu.co.in</span></p>
</div>

## 1. The industrial security challenge

<p class="principle">Principle — OT is now a board-level risk, and the tools most organisations use were never designed to defend it.</p>

Operational technology (OT) runs the physical world. It was engineered for safety and uptime in an era
before these networks were connected to everything else. Today they are connected, contested and
under-defended — and that makes OT a board-level risk.

<div class="stat-row">
<div class="stat"><b>&lt;10%</b><span>of OT networks have meaningful monitoring<em>Dragos, 2026</em></span></div>
<div class="stat"><b>~1 in 3</b><span>OT incidents first noticed by an operator, not a tool<em>Dragos IR, 2026</em></span></div>
<div class="stat"><b>~2×</b><span>rise in ransomware affecting industrial orgs<em>Dragos, 2025→2026</em></span></div>
</div>

Three realities define OT defense today:

- **IT and OT have converged.** An attacker who lands in the enterprise can reach the plant floor; an
  exposed engineering workstation becomes a path to a controller. Yet the two worlds still use different
  protocols, different asset types and — usually — different tools.
- **OT detection is hard, and mostly absent.** Industrial protocols carry process intent that a generic log
  pipeline cannot read. Where monitoring exists at all, it typically stops at *detect-and-notify*: it raises
  an alert and waits for a human, because automated response is considered too risky near a physical process.
- **The stack is fragmented.** Buyers assemble an OT monitor, a SIEM, a SOAR and a compliance tool from
  different vendors, then pay — in integration cost, in blind spots between the seams, and in time — for the
  privilege.

<p class="pull">In OT, a wrong automated action is not an inconvenience — it is a safety event.</p>

What is missing is a platform that is OT-native *and* able to act on what it sees, safely. That is the
platform this paper describes.

## 2. The 2026 threat landscape

<p class="principle">Principle — the adversary has moved from watching the process to preparing to disrupt it.</p>

Threat-intelligence reporting through 2026 describes industrial threat groups shifting from espionage toward
**disruption**, and specifically toward *mapping the control loop* — the engineering workstations, remote
access and identity systems that sit between an intruder and the physical process. New ICS-focused groups
have been tracked in 2026 alongside established ones, and ransomware against industrial organisations has
continued to climb.¹

The implication for defenders is concrete:

- **Visibility must extend beyond the core OT network** to the pathways adversaries actually use — remote
  access, identity, and the IT/OT boundary.
- **Intelligence must map to detections that fire** — a feed that does not change what the platform detects
  is noise.
- **Response must be fast — without ever endangering the process.** Speed and safety cannot be traded
  against each other on a plant floor.

## 3. Design principles

<p class="principle">Principle — every capability in RAT Flea Cortex is subordinate to a small set of non-negotiable rules.</p>

Four principles govern the platform's design. They are stated here because they explain every engineering
choice that follows.

- **OT-native, not IT-adapted.** Detection reasons about protocols and the physical process, not just logs.
- **Safe by default.** Collection is passive and read-only; no action touches a controller autonomously;
  high-impact response always requires a human.
- **Configuration-driven and continuously improvable.** Detection and response logic live in one validated
  configuration that a person or an AI can extend at runtime — without a vendor release.
- **Measurable.** Security posture is expressed as a coverage number a board can track, not a feeling.

The tension between the third and second principles — continuous change versus guaranteed safety — is the
central engineering problem RAT Flea Cortex solves. Chapters 5 and 6 explain how.

## 4. How RAT Flea Cortex works

<p class="principle">Principle — turn passive signal into safe action in five stages, on one platform.</p>

![How RAT Flea Cortex works](img/how-it-works.png)

- **Collect** — RAT Flea Cortex's own passive, read-only sensors tap the OT network directly (SPAN/TAP/broker) and
  decode the raw industrial protocols the devices emit — Modbus, S7comm, DNP3, IEC-104, GOOSE/IEC-61850,
  OPC-UA, EtherNet/IP·CIP, BACnet, TriStation, MQTT — with no third-party sensor required. Devices, gateways
  and log sources can also feed in directly over syslog, MQTT, Kafka, OPC-UA or HTTP push. *Optionally*,
  where a site already runs Nozomi, Claroty or Dragos, those alerts are normalised in too — but they are
  never a dependency.
- **Understand** — deep protocol inspection decodes traffic to the process variable; six detection engines,
  including a config-driven physics/process-aware engine, run against it.
- **Decide** — an agentic AI analyst correlates weak signals into incidents, enriches them with automated
  threat intelligence, attributes the activity to tracked adversaries, predicts the likely next move, and
  simulates a response.
- **Act safely** — response is gated by safety tiers and modelled on a process digital-twin first; the
  platform never writes to a controller autonomously.
- **Govern** — a SOC console, a measurable coverage score, compliance evidence and a tamper-evident audit.

**Collection is vendor-independent.** RAT Flea Cortex sees the plant from its own passive sensor and direct
device/log feeds; it does not require Nozomi, Claroty, Dragos or any other third-party probe. The adapters
for those tools exist only so a site that already owns them can reuse that investment. Remove them and RAT Flea Cortex
continues to collect, decode and detect directly from the OT network.

## 5. The safety governance model

<p class="principle">Principle — three independent lines of assurance wrap one protected core, so the engine can improve without the safety guarantees ever weakening.</p>

RAT Flea Cortex borrows the discipline of a three-lines governance model and builds it into the product itself.

![The RAT Flea Cortex safety governance model](img/governance.png)

- **Line 1 — the detection & response engine** does the work: rules, correlation, the eight engines, agentic
  investigation, and a proposed response for every incident.
- **Line 2 — safety-invariant enforcement** guards the work. A controller-write ban, an autonomy ceiling,
  schema validation and simulate-before-act are enforced *in code*. **This is the invention: no update —
  human, automation or AI — can weaken this line.**
- **Line 3 — independent audit & coverage** proves the work: a tamper-evident audit trail, coverage science
  against MITRE ATT&CK for ICS, and compliance mapping that produces evidence for operators and regulators.

Around these three lines runs a continuous improvement loop — detect, decide, act safely, measure, improve.
Every improvement re-enters Line 2 and is re-checked against the protected invariants before it can ever run.
This is what lets the platform keep getting better *and* stay safe next to a live process.

## 6. The four core mechanisms

<p class="principle">Principle — four mechanisms, explained by how they work, distinguish RAT Flea Cortex.</p>

**1 — A safety-governed, configuration-driven engine.** All detection and response logic is defined in one
schema-validated configuration. A person, an automation or an AI model can propose a change at runtime.
Before any change is applied, an invariant-enforcement step evaluates it against the protected safety block —
and **rejects** any change that would enable an autonomous controller write or raise the autonomy ceiling.
Because the protected fields are not themselves an editable target, the engine can be extended continuously
without ever becoming unsafe. *(This mechanism is a novel innovation.)*

**2 — Config-driven physics / process-aware detection.** Beyond protocol and signature rules, RAT Flea Cortex
evaluates whether a *protocol-valid* command is *physically* plausible for the monitored process — a setpoint
moved faster than the process can safely ramp, a safety-trip threshold shifted toward an unsafe value, an
interlock violated, or a live sensor frozen (loss of view). Each model is defined in configuration and
commissioned to the real plant envelope, so adding or tuning one is a config change, not a code release.

**3 — Simulate-before-act response.** Every process-adjacent response is first modelled against a digital
representation of the process. If the simulation predicts a safety violation, the action is blocked. Low-risk,
reversible actions run automatically; anything of higher impact requires human approval.

**4 — Coverage science.** RAT Flea Cortex measures how much of the relevant attack surface it actually covers —
against MITRE ATT&CK for ICS and the techniques of the adversaries targeting the customer's sector — turning
"are we secure?" into a number a board can track.

<p class="pull">Threat intelligence is only useful when it maps to a detection that fires.</p>

## 7. Platform architecture

<p class="principle">Principle — one open-source platform spans every layer, wrapped by a configuration plane and a data-security plane.</p>

For technical evaluators, the detailed architecture shows every layer from sources to experience, and the two
cross-cutting planes — the unified configuration that drives every layer, and the data-security plane
that wraps the stack.

![RAT Flea Cortex technical architecture](img/architecture.png)

The configuration plane is the single source of truth: schema-validated, LLM-updatable, hot-reloaded on a
single edit, and — critically — carrying the protected safety invariants described in Chapter 5. The
data-security plane enforces TLS and encryption at rest, role-based access, rate limiting, data residency and
a tamper-evident audit across every layer.

### Protocol coverage — a two-tier model, honestly counted

<p class="principle">Principle — depth where it matters, breadth everywhere, and an honest number for each.</p>

RAT Flea Cortex recognises protocols the way the leading platforms actually count them: in two tiers. A curated
**deep-DPI** set of **19 protocols** is decoded all the way to the process variable — function code, register,
object, service — which is what lets the physics and sequence engines reason about intent. A much larger
**identification** tier recognises and classifies a further **326 protocols and variants** by port, ethertype
and signature (name, vendor, domain, risk), and **467 device/vendor profiles** fingerprint real product
families. Counted together — as the market's headline "1,000+ protocols" numbers are (a leading vendor's
figure explicitly counts "protocols and device profiles together") — RAT Flea Cortex recognises **812** entries across
industrial, utility, building, process, semiconductor, medical, transport and IT/network domains. We report
the deep-DPI number separately and plainly, because depth and breadth are not the same claim.

## 8. Product capabilities at a glance

<p class="principle">Principle — one platform, from the wire to the decision, delivered in your environment.</p>

RAT Flea Cortex unifies what the market usually splits across a sensor vendor, a SIEM, a SOAR and a
threat-intelligence subscription. The table summarises what ships today (platform v1.11.0).

| Pillar | Capabilities |
|---|---|
| **Collection** | Native **NERVE-PS** passive sensor (GA) — read-only SPAN/TAP + PCAP decode; **812 protocols recognized** (19 deep-DPI to the process variable + 326 identified by signature + 467 device profiles); sensor-agnostic adapters (Nozomi, Claroty, Dragos, CEF); streaming ingestion (syslog, HTTP, MQTT, Kafka). |
| **Detection** | **8 engines**, **261 detections**, full **ATT&CK-for-ICS** coverage; physics/process-aware; per-function-code and per-vendor; stateful windowed, sequence and first-seen-baseline engines; config-driven — a new detection is a validated config change, not a code release. |
| **Threat intelligence** | Live **STIX 2.x / TAXII 2.1 / MISP** feed loaders; runtime IoC matching with actor attribution; threat-informed coverage scoring; air-gapped-safe (push-in). |
| **Investigation (AI)** | Agentic, in-tenant autonomous investigation; predictive next-move + time-to-impact; natural-language hunting (NLQ). |
| **Response (SOAR)** | OT-safe, tiered automation (tiers 0–3); simulate-before-act against a digital twin; **protected safety invariants** no update can weaken (controller-write ban, max-autonomous-tier). |
| **Segmentation Assurance** | Intent × Permitted × Observed reconciliation; 8 firewall parsers; rule→file→line attack-path analysis; posture drift; violations on the live incident timeline. |
| **Access & governance** | Web-GUI login (JWT sessions, 4-role RBAC, **OIDC SSO**, lockout, audit); scoped API keys; mapped, SHA-256-manifested compliance-evidence exports (IEC 62443, NERC CIP, NIS2). |
| **Data & platform** | Hot search + immutable object-store **cold tiering** with rollover and restore; durable PostgreSQL / OpenSearch; in-tenant AI; air-gapped-ready; a single unified config as the source of truth, hot-reloaded. |
| **Operations** | Guided onboarding with learned baselines and threshold calibration; SIEM self-health and capacity; Prometheus metrics; production hardening (TLS, Kubernetes, fail-fast preflight). |

<div class="stat-row">
<div class="stat"><b>812</b><span>protocols recognized</span><em>19 deep-DPI + identify + profiles</em></div>
<div class="stat"><b>261</b><span>detections</span><em>8 engines · full ATT&CK-for-ICS</em></div>
<div class="stat"><b>1</b><span>platform</span><em>collect → detect → decide → respond</em></div>
</div>

What makes the set cohere is the configuration plane: the engine, the console and the documentation all
move together from a single validated edit, and the safety invariants that make closed-loop response
acceptable next to a live process are enforced in code, outside the reach of any config or model update.

## 9. The incident response lifecycle

<p class="principle">Principle — a single, auditable path from a weak signal to a safe response, with a human gate wherever the process could be touched.</p>

![From passive signal to safe, auditable response](img/response-flow.png)

The lifecycle runs through four phases — detect, decide, respond, govern — across seven stages. Reversible
actions (isolating a session, raising a priority case) run automatically; anything that could touch a safety
controller is held for human approval. The controller-write ban holds at every step and is enforced in code,
not policy.

## 10. Illustrative walkthrough: a signalling attack, stopped safely

*The following is an illustrative walkthrough based on the platform's built-in rail-signalling scenario, not
a customer incident.*

1. **Weak signal.** A passive sensor on the signalling segment observes a remote-access session from an
   external address to an engineering workstation — outside any maintenance window.
2. **Escalation.** Minutes later it sees IEC-104 commands to a signal and a points machine, plus a GOOSE
   state anomaly.
3. **Physics gate.** The physics engine flags the command as *implausible* for the current process state — a
   protocol-valid instruction that should not be issued here, now.
4. **Correlation.** RAT Flea Cortex joins the remote session and the commands into a single incident and maps it
   onto the ICS kill chain and the Purdue attack path.
5. **AI investigation.** The agentic analyst attributes the techniques to an active ICS adversary via the
   automated intel feed, and predicts the likely next move.
6. **Safe response.** The proposed response is simulated on the process twin. Reversible actions run
   automatically; anything that would touch the signalling controller is held for human approval. The
   controller-write ban holds throughout.
7. **Governance.** The SOC sees the full case in one place; every step is recorded in the tamper-evident
   audit.

The point: the same safety guarantees that make the response trustworthy are the ones no update can remove.

## 11. Measuring coverage

<p class="principle">Principle — posture is a number, and gaps are a backlog — not a feeling and not a secret.</p>

RAT Flea Cortex continuously computes a coverage score from the live detection library: ATT&CK for ICS technique
coverage, coverage of the specific techniques used by active adversaries (threat-informed defense), and
capability coverage. Every detection is attributed to the tracked adversaries whose ATT&CK-for-ICS techniques
it covers, so the score answers the question that matters — *would we catch the groups aimed at plants like
ours?* Gaps are surfaced as a prioritised detection-engineering backlog rather than hidden.

## 12. The platform in action

<p class="principle">Principle — a security product earns trust by being shown, not just described.</p>

The screenshots below are from the live RAT Flea Cortex console. The **Command center** gives a 24/7 picture —
severity mix, alert volume, detections by engine (including the physics engine), and the incidents that need
a look — all computed from the engine's current telemetry.

![RAT Flea Cortex Command center](img/console-cmd-center.png)

**Coverage & efficacy** turns posture into a measured number: ATT&CK-for-ICS technique coverage, per-adversary
playbook coverage, and where RAT Flea Cortex sits against the market — built from the live detection library.

![Coverage and efficacy](img/console-coverage.png)

## 13. Operating the platform: intel, hunting, onboarding & evidence

<p class="principle">Principle — the day-to-day work of a SOC — attribute, hunt, onboard, prove — is built in, not bolted on.</p>

**Automated threat intelligence & attribution.** RAT Flea Cortex auto-enriches every event against an indicator
set and tracked-adversary map (CISA KEV, MITRE ATT&CK for ICS, MISP, Dragos WorldView), attributing activity
to groups such as BAUXITE, VOLTZITE, ELECTRUM and XENOTIME and feeding the threat-informed coverage score.

![Threat intelligence and attribution](img/console-threat-intel.png)

**Natural-language hunting.** An analyst asks a question in plain language — *"critical OT writes to exposed
controllers"* — and RAT Flea Cortex translates it into a structured filter over severity, engine, technique, protocol,
asset and exposure, then queries the engine. Prebuilt and saved hunts turn a coverage gap into a hunt today
and a detection tomorrow.

![Natural-language threat hunting](img/console-hunt.png)

**Guided onboarding.** A pilot follows a fixed, checkable sequence — confirm connectivity, register each
sensor or feed, push a test event, verify data flow, capture a baseline coverage score — so going live is
low-risk and measurable rather than a leap of faith.

![Guided pilot onboarding](img/console-onboarding.png)

**Compliance evidence export.** For each control, RAT Flea Cortex links the live detections that evidence it (via the
IEC 62443 security-requirement tags the rules carry), attaches the tamper-evident audit excerpt and the
coverage score, and emits a SHA-256-manifested bundle in JSON, CSV, HTML or Markdown — an attestation an
auditor can consume directly.

**Segmentation Assurance.** A configuration-only validator answers one question — *what do my firewall rules
permit?* RAT Flea Cortex triangulates **three planes of truth** and reconciles them: what the design **intends**
(approved conduits), what the device configs **permit** (parsed from 8 vendors — Palo Alto, Cisco ASA/IOS,
FortiGate, Juniper SRX, Check Point, Cisco Firepower and generic), and what traffic has actually **crossed**
(from the live engine). Every gap is a specific, severity-ranked finding mapped to IEC 62443 and NERC CIP-005
and traced to the exact rule, file and line. Active violations are published onto the live incident timeline,
shadowed rules are auto-flagged with their covering rule, and every fix is an OT-safe boundary action — never
a controller write.
The output a config-only tool cannot produce: *the firewall permitted the exact path the attacker observably
used, and it was never in the design.* And because RAT Flea Cortex owns the response plane, each finding becomes an
**OT-safe, tiered remediation** at the IT/OT conduit — never a controller write — while **drift detection**
flags a new permitted path or a new violation continuously, not once a year.

![RAT Flea Cortex Segmentation Assurance — Intent × Permitted × Observed](img/console-segmentation.png)

## 14. Security, data protection & privacy

<p class="principle">Principle — your data stays in your environment, and the platform is hardened by default.</p>

- **Your data stays in your environment** — on-premises, private cloud or air-gapped. RAT Flea Cortex is not a
  multi-tenant service and performs no "phone-home".
- **Secure by default** — authenticated, role-based access (four least-privilege roles); encryption in transit
  and at rest; hardened, least-privilege containers; default-deny network egress; per-client rate limiting; a
  fail-fast production preflight that refuses to boot on an unsafe misconfiguration.
- **Enterprise sign-in** — a web-GUI login with signed **JWT** sessions and PBKDF2-hashed credentials,
  **single sign-on** via OpenID Connect (Entra ID, Okta, Keycloak), per-account lockout, and an audited
  sign-in trail. Service accounts (sensors, integrations) use scoped API keys. Every role is enforced
  server-side, independent of the GUI.
- **In-tenant AI** — the AI runs inside your environment; your telemetry is never sent out for training.
- **Passive and safe** — collection on safety-critical segments is read-only, with a data-diode uplink
  supported for the most sensitive zones.
- **Privacy by design** — only the telemetry required for detection is processed, retention is configurable
  to the operator's evidence policy, and the audit trail records who did what, when.

## 15. Deployment & operations

<p class="principle">Principle — start in a single command, scale to a hardened production footprint, support the air-gapped site.</p>

- **Proof of concept** — a single container stands the platform up with representative scenarios, for
  evaluation in minutes.
- **Production** — hardened Docker or Kubernetes with TLS, role-based access and a durable datastore
  (PostgreSQL / OpenSearch). Streaming ingestion connects real feeds over syslog, MQTT, Kafka or HTTP push,
  and third-party sensor adapters; a Prometheus `/metrics` endpoint, health and readiness probes and
  structured logging make it observable.
- **Air-gapped** — an offline installation path for sites with no outbound connectivity, with intelligence
  and content delivered out-of-band.

Moving from evaluation to production connects your real feeds and a durable datastore; the engine, console,
configuration and safety logic are unchanged by that step.

## 16. Industry coverage

<p class="principle">Principle — tuned content, not a generic ruleset, for every industry RAT Flea Cortex serves.</p>

RAT Flea Cortex ships tuned content — detections, playbooks, protocols and compliance mapping — across OT
industries: **energy & grid, water & wastewater, oil & gas, chemical, rail & transport, ports/maritime &
aviation, manufacturing, pharma & life sciences, food & beverage, mining & metals, building automation, data
centers and healthcare.** Each pack maps to the relevant standards (IEC 62443, NERC CIP, CLC/TS 50701 and
others).

## 17. Market fit & competitive standing

<p class="principle">Principle — depth where it matters, honesty about where we stand.</p>

Gartner now frames this category as **CPS Protection Platforms** (cyber-physical systems), not "OT SIEM."
The recognised leaders are visibility-first platforms that discover assets passively and lean on an
external SIEM/SOAR to act.

| Vendor | Core identity (2026) | Response model |
|---|---|---|
| **Dragos** | Deepest ICS threat intelligence (WorldView; managed OT Watch) | Detections + playbooks; containment via integrations |
| **Claroty** | Broadest XIoT scope (OT/IoT/BMS/medical); Team82 research | Enforcement needs a separate layer |
| **Nozomi** | Deployment flexibility + SIEM-friendliness; wireless + endpoint sensing | Mostly visibility-first |
| **Microsoft Defender for IoT** | Sentinel-native; broad protocol identification | Native Sentinel/XDR SOAR |
| **Tenable OT** | Exposure/vulnerability management + compliance | Opens tickets, updates firewalls |
| **TXOne** | OT-native endpoint + enforcement | Prevention / segmentation focus |

**Four patterns define the market:** detection is strong but **response is the structural gap** (most lean
on an external SIEM/SOAR); pricing is **per-asset appliance** economics; threat intel is **open and
closed** (open STIX/TAXII/MISP ingestion is rarely a headline); and ownership is **consolidating** (Dragos
under Accenture, Nozomi under Mitsubishi), raising independence questions.

### Where RAT Flea Cortex fits

RAT Flea Cortex is the platform that **closes the loop the market leaves open** — it detects, investigates with
agentic AI, and **responds safely on one platform**, with its own passive sensor, open threat-intel
standards, and long-horizon tiered storage, all delivered inside the customer's environment.

**Where RAT Flea Cortex leads or differentiates**

- Unified **detection + safe response + collection + intel** in one software — the market's structural gap
  (response) is RAT Flea Cortex's core.
- **Open-standard** threat-intel ingestion (STIX/TAXII/MISP) versus mostly closed open feeds.
- **Config-editable detection** — no per-rule code; buyers can tune content themselves.
- **Segmentation Assurance** — a reconciliation category the visibility-first leaders do not ship.
- **Air-gapped-first, in-tenant** delivery and **software economics** — collection is included, not a
  separate per-asset appliance line.

**Where the market still leads RAT Flea Cortex (the honest gaps)**

- **Deep-DPI depth** — incumbents decode more protocols all the way to the process variable; RAT Flea Cortex's deep
  tier is a curated 19 (recognition breadth is at 812 and growing).
- **Original adversary intelligence** — RAT Flea Cortex consumes feeds; it does not yet produce tracked-group
  research the way Dragos and Claroty do.
- **Wireless and endpoint sensing**, a large **install base**, analyst recognition, and **managed services**
  are all areas where incumbents are ahead today.

<p class="pull">Best-fit buyer: an operator who wants detection and safe response unified, values open
threat-intel standards and in-tenant or air-gapped delivery, and is covered by RAT Flea Cortex's protocol set — rather
than one buying primarily for maximal protocol breadth, wireless sensing, or a managed SOC.</p>

A fuller treatment, with sources, is maintained alongside this paper as the RAT Flea Cortex Market Positioning
brief.

## 18. Practical considerations & limitations

<p class="principle">Principle — we state trade-offs plainly, because that is how trust is earned.</p>

- **Passive visibility depends on sensor placement.** RAT Flea Cortex sees what its sensors can see; coverage of
  a segment requires an appropriately placed SPAN/TAP or broker tap.
- **Physics models require commissioning.** Process-aware detection is tuned to each plant's process
  envelope; this is a short engagement, not an out-of-the-box default for every asset.
- **Live deployment integrates your feeds.** The platform ships with representative scenarios; a production
  deployment connects your real sensor and log feeds and a durable datastore.
- **Comparative positioning is our own assessment.** Statements comparing RAT Flea Cortex to other approaches
  reflect the vendor's evaluation, not a certified third-party benchmark.
- **Coverage figures are environment-specific.** A coverage score reflects the customer's own detection
  content and data, and will differ between environments.

## 19. Standards & compliance alignment

<p class="principle">Principle — detection and governance map to the frameworks auditors and regulators already use.</p>

RAT Flea Cortex is designed to align with, and produce evidence for, the standards that matter to critical
infrastructure operators:

- **IEC 62443** — zones and conduits, security levels, and the IT/OT boundary.
- **MITRE ATT&CK for ICS** — the technique taxonomy behind the coverage score.
- **CLC/TS 50701 (EN 50701)** — railway cybersecurity.
- **NERC CIP** — North American bulk electric system.
- **Sector and national regulations** — mapped per industry content pack.

The compliance module turns detections and audit records into mapped, hashed evidence, reducing the manual
effort of demonstrating conformance.

## 20. Roadmap

<p class="principle">Principle — an honest view of what is proven today and what is planned next.</p>

![Platform roadmap](img/roadmap.png)

Items under **Now** are available today. Items under **Next** and **Later** are intentions that reflect
current planning, not commitments, and may change.

## 21. Conclusion

OT security has reached the point where seeing an attack is not enough — defenders need to act on it, safely,
on one platform. RAT Flea Cortex is built for exactly that: OT-native detection, AI-driven investigation, and a
response layer governed by safety invariants that no update can weaken.

**The next step is a low-risk evaluation:** a proof of concept you can stand up in a single command, followed
by a guided pilot against live telemetry in your own environment, with your data staying in place. To start a
conversation or request a pilot, visit **www.nervesecu.co.in**.

## Appendix A. References

1. Dragos, *OT/ICS Cybersecurity Threat Landscape* and *Year in Review*, 2026 — https://www.dragos.com/ot-cybersecurity-year-in-review/
2. U.S. Cybersecurity & Infrastructure Security Agency (CISA), *ICS Advisories & Known Exploited Vulnerabilities*, ongoing — https://www.cisa.gov/topics/industrial-control-systems
3. MITRE, *ATT&CK for ICS* — https://attack.mitre.org/matrices/ics/
4. International Electrotechnical Commission, *IEC 62443* series (industrial automation and control systems security).
5. CENELEC, *CLC/TS 50701* (railway applications — cybersecurity).
6. RAT Flea Cortex Security — *www.nervesecu.co.in*

<div class="backnote">
<b>About.</b> RAT Flea Cortex is a open-source OT/IIoT/IoT security platform created by Sudheer Kumar, Security
Architect, as part of the RAT Flea platform (<b>www.nervesecu.co.in</b>), delivered entirely within the
customer's environment.<br><br>
<i>Open source · Apache-2.0 · RAT Flea Cortex · Platform v1.11.0 · 2026. Provided for evaluation. Screenshots
are from the live console on a demonstration dataset. Statistics are attributed to their sources and dated;
comparative statements reflect RAT Flea Cortex's own assessment and are not certified third-party benchmarks.<br><br>
<b>Trademarks &amp; data.</b> RAT Flea Cortex™ and RAT Flea Cortex™ are trademarks of Sudheer Kumar. All other vendor,
product and protocol names (Siemens, Rockwell, Schneider, ABB, Honeywell, Emerson, Yokogawa, Mitsubishi,
Omron, GE, Beckhoff, Phoenix Contact, B&amp;R, WAGO, Triconex, and the protocol names) are trademarks of their
respective owners and are used nominatively to describe detection coverage — no affiliation or endorsement is
implied. All telemetry shown is synthetic; no third‑party packet captures are redistributed. Parser and
detections were validated against public OT capture corpora used under their own terms.</i>
</div>
