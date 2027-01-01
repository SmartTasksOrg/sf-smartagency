# sf-smartagency — a signed, canonical status ledger for multi-agent systems

**One authoritative, signed record of what each agent is and where it stands — so the fleet can't disagree with itself.**

```
pip install sf-smartagency        # one command · imports out of the box
```

Keywords: agent registry · signed status ledger · multi-agent coordination · canonical agent state · agent provenance · tamper-evident agent records · fleet source of truth.

🏛 **Maps to:** NIST AU · ISO 27001 A.8.15 · EU AI Act Art.12 (record-keeping) — supporting technical controls + audit evidence, **not** a compliance product (see COMPLIANCE-CROSSWALK.md; not legal advice).

---

<!-- smarttasks-stackmap -->
## ðŸ§± Where this fits in the stack

Position of **sf-smartagency** in the SmartTasks / IAIso dependency graph, derived from the repos' own manifests. Full map: [dependency & link matrix](https://github.com/SmartTasksOrg/IAISO/blob/main/IAIso/DEPENDENCY_MATRIX.md).

**Supporting repos it depends on (upstream):** [sf-smartfabric](https://github.com/SmartTasksOrg/sf-smartfabric)

**Dependent repos that build on it (downstream):** [IAISO](https://github.com/SmartTasksOrg/IAISO)

```mermaid
flowchart TD
  sf_smartfabric([sf-smartfabric]) --> sf_smartagency
  sf_smartagency([sf-smartagency]):::self
  sf_smartagency --> IAISO([IAISO])
  classDef self fill:#0b6,stroke:#073,color:#fff;
```
<!-- /smarttasks-stackmap -->

## 🔎 Symptoms you may be seeing

- Different parts of the fleet **disagree about an agent's status** or who's authoritative.
- Agent records are **unsigned** — you can't prove one wasn't edited.
- There's **no canonical source of truth** for the agent roster.
- Status changes have **no audit trail** you could show later.

## 👥 Who this is for

Platform teams running many agents who need one signed, canonical record of the fleet's state.

## ⚠️  The problem

When every component keeps its own copy of 'who exists and what state they're in,' they drift. A signed, canonical ledger makes the fleet agree — and makes disagreement provable.

## 🔥  The risk

| if this happens … | area | unchecked |
|---|---|:--:|
| components disagree on status | consistency | ✕ drift |
| unsigned agent record | integrity | ✕ forgeable |
| no status audit trail | evidence | ✕ none |

## ✅  The solution

```python
# the canonical registry + signed status ledger + pressure-zone monitor
from sf_smartagency import Registry, StatusLedger, Monitor, Decision
# see sf_smartagency.demo.run() for an end-to-end signed-ledger walkthrough
```

## 🔌  Snaps into your stack

| you have | the one line |
|---|---|
| an agent roster | `Registry(...)` |
| status changes | `StatusLedger` (signed, canonical) |
| pressure/zone checks | `Monitor(registry, ledger)` → Decision |
| an auditor | `AuditLog` over the ledger |

## ▶  Reproduce *your* symptom in 60 seconds

```
python -m pytest tests/test_symptoms.py -q
python tests/test_symptoms.py
```

## 🔬  Proof

```
 ✓ imports out of the box
 ✓ ships a signed canonical status ledger + monitor
 ✓ symptom tests pass — the shipped signed-ledger demo runs end to end
```

## 🧩 The rest of the stack — this is one control; the family is the moat

| the gap this package doesn't close alone | the sibling that does |
|---|---|
| identity / attestation | **sf-smarthardwareguard** |
| fleet-wide consent | **sf-consentsync** |
| the kill switch | **sf-smartswitch** |

Closure is a property of the **stack** (24 installable packages + `iaiso-layer0-governor`, the out-of-process Layer-0 enforcer) plus the infra you run (egress proxy, the hypervisor/KVM host) — not of any single package.

Part of the IAIso / Smart family. Apache-2.0.

<!-- smarttasks-funding -->
## Supporting this work

Open-source work from **[SmartTasks.Cloud](https://smarttasks.cloud)**. We give back about 80% of
what we learn building SmartTasks - the vetted registry, [IAIso](https://github.com/SmartTasksOrg/IAISO)
and SmartFabric - as free, open tools, and we're for keeping a **human in the loop (HITL)**. Two ways
to keep it going:

- **[Fund the work](https://smarttasks.cloud/open-source)** - one-time or monthly, any amount helps
  keep these tools free. Already a monthly supporter? [Manage it here](https://smarttasks.cloud/open-source/manage).
- **[Rep the crew that keeps a human in the loop](https://smarttasks.cloud/shop)** - HITL merch
  (print-on-demand, U.S. shipping). The badge; the mission is the point.

Prefer not to spend anything? Sign up for updates on the same page - and share the work.
