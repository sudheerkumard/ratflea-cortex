<div class="toc">
<h3>In this paper</h3>
<ol>
<li>Executive summary</li>
<li>The problem: OT is exposed, and the tools don't fit</li>
<li>Threat context: 2026</li>
<li>The NERVE Cortex approach</li>
<li>Under the hood: the four mechanisms</li>
<li>Technical architecture</li>
<li>Illustrative walkthrough: a signalling attack, stopped safely</li>
<li>Measuring what matters: coverage science</li>
<li>Practical considerations &amp; limitations</li>
<li>Industry coverage</li>
<li>Security, data protection &amp; deployment</li>
<li>Conclusion &amp; next steps</li>
<li>References</li>
</ol>
</div>

## 1. Executive summary
Operational technology (OT) runs the physical world — water treatment, power grids, railways, pipelines
and factories. It was engineered for safety and uptime, in an era before these networks were connected to
everything else. Today they are connected, contested, and under-defended, and that makes OT a board-level
risk.

Most organisations defend OT with tools that were never designed for it. IT security platforms cannot
decode industrial protocols or reason about a physical process. Passive OT monitors can *see* an attack but
cannot *safely respond* to it. The result is a patchwork of a monitor, a SIEM, a SOAR and a compliance
tool — and a dangerous gap between detection and safe action.

**NERVE Cortex is a single platform that closes that gap.** It unifies OT-native detection, correlation,
exposure management, AI-driven investigation and *safe* automated response across IT, OT and IIoT/IoT. Its
defining idea is a **safety-governed, configuration-driven engine**: detection and response logic live in
one validated configuration that a person — or an AI — can extend at runtime, while a set of protected
safety invariants (a controller-write ban and an autonomy ceiling) **cannot be weakened by any update.**
This is what lets the platform keep improving *and* remain safe to run next to a live process.

This paper explains the problem with evidence, how NERVE Cortex works, the mechanisms that make it
different, an illustrative walkthrough, and how it is deployed securely inside your environment. It also
states, plainly, what the platform does not do.

## 2. The problem: OT is exposed, and the tools don't fit
Three realities define OT defense today.

<div class="stat-row">
<div class="stat"><b>&lt;10%</b><span>of OT networks have meaningful monitoring<em>Dragos, 2026</em></span></div>
<div class="stat"><b>~1 in 3</b><span>OT incidents first noticed by an operator, not a tool<em>Dragos IR, 2026</em></span></div>
<div class="stat"><b>~2×</b><span>rise in ransomware affecting industrial orgs<em>Dragos, 2025→2026</em></span></div>
</div>

**IT and OT have converged.** An attacker who lands in the enterprise can reach the plant floor; an exposed
engineering workstation becomes a path to a controller. Yet the two worlds still use different protocols,
different asset types and — usually — different tools.

**OT detection is hard, and mostly absent.** Industrial protocols carry process intent that a generic log
pipeline cannot read. Where monitoring exists at all, it typically stops at *detect-and-notify*: it raises
an alert and waits for a human, because automated response is considered too risky near a physical process.

<p class="pull">In OT, a wrong automated action is not an inconvenience — it is a safety event.</p>

**The stack is fragmented.** Buyers assemble an OT monitor, a SIEM, a SOAR and a compliance tool from
different vendors, then pay — in integration cost, in blind spots between the seams, and in time — for the
privilege. What is missing is a platform that is OT-native *and* able to act on what it sees, safely.

## 3. Threat context: 2026
The adversary has matured. Threat-intelligence reporting through 2026 describes industrial threat groups
moving from espionage toward **disruption**, and specifically toward *mapping the control loop* — the
engineering workstations, remote access and identity systems that sit between an intruder and the physical
process. New ICS-focused groups have been tracked in 2026 alongside established ones, and ransomware against
industrial organisations has continued to climb. [See References.]

The implication for defenders is concrete: visibility must extend beyond the core OT network to the
pathways adversaries actually use, intelligence must map to detections that *fire*, and response must be
fast — without ever endangering the process.

## 4. The NERVE Cortex approach
NERVE Cortex turns passive signal into safe action in five stages, on one safety-governed platform.

![How NERVE Cortex works](img/how-it-works.png)

- **Collect** — native passive, read-only sensors (and third-party sensor ingestion) across OT, IIoT and IoT.
- **Understand** — deep protocol inspection decodes traffic to the process variable; six detection engines,
  including a physics/process-aware engine, run against it.
- **Decide** — an agentic AI analyst correlates weak signals into incidents, enriches them with live threat
  intelligence, predicts the likely next move, and simulates a response.
- **Act safely** — response is gated by safety tiers and modelled on a process digital-twin first; the
  platform never writes to a controller autonomously.
- **Govern** — a SOC console, measurable coverage score, compliance mapping and tamper-evident audit.

## 5. Under the hood: the four mechanisms
Four mechanisms, working together, distinguish NERVE Cortex. We explain *how* each works, not just that it
exists.

**1 — A safety-governed, configuration-driven engine.** All detection and response logic is defined in one
schema-validated configuration. A person, an automation, or an AI model can propose a change at runtime.
Before any change is applied, an invariant-enforcement step evaluates it against the protected safety block —
and **rejects** any change that would enable an autonomous controller write or raise the autonomy ceiling.
Because the protected fields are not themselves an editable target, the engine can be extended continuously
without ever becoming unsafe. *(This mechanism is a proprietary innovation; a patent application is in
preparation.)*

**2 — Physics / process-aware detection.** Beyond protocol and signature rules, NERVE Cortex evaluates
whether a *protocol-valid* command is *physically* plausible for the monitored process — for example, a
setpoint or breaker command that is syntactically correct but would drive the process into an unsafe state.
This catches attacks engineered to look legitimate on the wire.

**3 — Simulate-before-act response.** Every process-adjacent response is first modelled against a digital
representation of the process. If the simulation predicts a safety violation, the action is blocked. Low-risk,
reversible actions run automatically; anything of higher impact requires human approval.

**4 — Coverage science.** NERVE Cortex measures how much of the relevant attack surface it actually covers —
against the MITRE ATT&CK for ICS framework and the techniques of the adversaries targeting the customer's
sector — turning "are we secure?" into a number a board can track.

<p class="pull">Threat intelligence is only useful when it maps to a detection that fires.</p>

## 6. Technical architecture
For technical evaluators, the detailed architecture shows every layer and the two cross-cutting planes —
the proprietary configuration and the data-security plane — that wrap the stack.

![NERVE Cortex technical architecture](img/architecture.png)

## 7. Illustrative walkthrough: a signalling attack, stopped safely
*The following is an illustrative walkthrough based on the platform's built-in rail-signalling scenario, not
a customer incident.*

1. **Weak signal.** A passive sensor on the signalling segment observes a remote-access session from an
   external address to an engineering workstation — outside any maintenance window.
2. **Escalation.** Minutes later it sees IEC-104 commands to a signal and a points machine, plus a GOOSE
   state anomaly.
3. **Physics gate.** The physics engine flags the command as *implausible* for the current process state —
   a protocol-valid instruction that should not be issued here, now.
4. **Correlation.** NERVE Cortex joins the remote session and the commands into a single incident and maps
   it onto the ICS kill chain and the Purdue attack path.
5. **AI investigation.** The agentic analyst matches the techniques to an active ICS adversary via live
   intelligence, and predicts the likely next move.
6. **Safe response.** The proposed response is simulated on the process twin. Reversible actions —
   isolating the workstation's session, raising a priority case — run automatically; anything that would
   touch the signalling controller is held for human approval. The controller-write ban holds throughout.
7. **Governance.** The SOC sees the full case in one place; every step is recorded in the tamper-evident
   audit.

The point: the same safety guarantees that make the response trustworthy are the ones no update can remove.

## 8. Measuring what matters: coverage science
NERVE Cortex continuously computes a coverage score — ATT&CK for ICS technique coverage, coverage of the
specific techniques used by active adversaries, and capability coverage — from the live detection library.
Gaps are surfaced as a prioritised detection-engineering backlog rather than hidden. This gives security
leaders a defensible, measurable posture, and gives engineers a clear place to improve next.

## 9. Practical considerations & limitations
We state trade-offs plainly, because that is how trust is earned.

- **Passive visibility depends on sensor placement.** NERVE Cortex sees what its sensors can see; coverage of
  a segment requires an appropriately placed SPAN/TAP or broker tap.
- **Physics models require commissioning.** Process-aware detection is tuned to each plant's process envelope;
  this is a short engagement, not an out-of-the-box default for every asset.
- **Live deployment integrates your feeds.** The platform ships with representative scenarios; a production
  deployment connects your real sensor and log feeds and a durable datastore. The engine, console and safety
  logic are unchanged by that step.
- **Comparative positioning is our own assessment.** Statements comparing NERVE Cortex to other approaches
  reflect the vendor's evaluation, not a certified third-party benchmark.
- **Coverage figures are environment-specific.** A coverage score reflects the customer's own detection
  content and data, and will differ between environments.

## 10. Industry coverage
NERVE Cortex ships tuned content — detections, playbooks, protocols and compliance mapping — across OT
industries: **energy & grid, water & wastewater, oil & gas, chemical, rail & transport, ports/maritime &
aviation, manufacturing, pharma & life sciences, food & beverage, mining & metals, building automation, data
centers and healthcare.** Each pack maps to the relevant standards (IEC 62443, NERC CIP, CLC/TS 50701 and
others).

## 11. Security, data protection & deployment
- **Your data stays in your environment** — on-premises, private cloud or air-gapped. NERVE Cortex is not a
  multi-tenant service and performs no "phone-home".
- **Secure by default** — authenticated, role-based access; encryption in transit and at rest; hardened,
  least-privilege containers; default-deny network egress.
- **In-tenant AI** — the AI runs inside your environment; your telemetry is never sent out for training.
- **Passive and safe** — collection on safety-critical segments is read-only, with data-diode uplink
  supported for the most sensitive zones.
- **Deployment options** — a single container for a proof of concept; hardened Docker or Kubernetes with TLS
  and a durable datastore for production; an offline path for air-gapped sites.

## 12. Conclusion & next steps
OT security has reached the point where seeing an attack is not enough — defenders need to act on it, safely,
on one platform. NERVE Cortex is built for exactly that: OT-native detection, AI-driven investigation, and a
response layer governed by safety invariants that no update can weaken.

**The next step is a low-risk evaluation:** a proof of concept you can stand up in a single command, followed
by a guided pilot against live telemetry in your own environment, with your data staying in place.

## 13. References
1. Dragos, *OT/ICS Cybersecurity Threat Landscape* and *Year in Review*, 2026 — https://www.dragos.com/ot-cybersecurity-year-in-review/
2. U.S. Cybersecurity & Infrastructure Security Agency (CISA), *ICS Advisories & Known Exploited Vulnerabilities*, ongoing — https://www.cisa.gov/topics/industrial-control-systems
3. MITRE, *ATT&CK for ICS* — https://attack.mitre.org/matrices/ics/
4. International Electrotechnical Commission, *IEC 62443* series (industrial automation and control systems security).
5. CENELEC, *CLC/TS 50701* (railway applications — cybersecurity).

---
<div class="backnote">
<b>About.</b> NERVE Cortex is a proprietary OT/IIoT/IoT security platform created by Sudheer Kumar, Security
Architect, as part of the NERVE platform, delivered entirely within the customer's environment.<br><br>
<i>Proprietary &amp; Confidential · NERVE Cortex · 2026. Provided for evaluation. Statistics are attributed
to their sources and dated; comparative statements reflect NERVE Cortex's own assessment and are not
certified third-party benchmarks.</i>
</div>
