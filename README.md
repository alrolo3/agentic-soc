# Autonomous Agentic SOC

An AI-powered Security Operations Center that autonomously processes Wazuh security alerts through a multi-stage pipeline of specialized LLM agents. Each critical stage uses reflection-based quality assurance (Agent + Judge loops) to ensure accuracy before progressing.

**Stack**: LangGraph | Wazuh | OpenSearch | Pydantic | OpenAI-compatible LLMs

---

## Architecture

```mermaid
flowchart TD
    %% ── Stage 1: Alert Ingestion ──────────────────────────
    WZ[("Wazuh / OpenSearch")] -->|raw hits| AF["Alert Fetcher"]
    AF --> NR["Normalizer"]
    NR --> NA["NormalizedAlert[]"]

    subgraph S1["1 · Alert Ingestion"]
        AF
        NR
        NA
    end

    %% ── Stage 2: Observation Extraction ───────────────────
    NA --> OA["Observation Agent"]
    OA <-->|"reflection loop"| OJ["Observation Judge"]
    OA --> OBS["IncidentObservationResultV2"]

    subgraph S2["2 · Observation Extraction"]
        OA
        OJ
        OBS
    end

    %% ── Stage 3: Case Building ────────────────────────────
    OBS --> CB["Case Builder Agent"]
    CB <-->|"reflection loop · per-host fan-out"| CJ["Case Builder Judge"]
    CB --> CR["CaseBuildResult"]
    CR --> CS["IncidentCaseSeed[]"]

    subgraph S3["3 · Case Building"]
        CB
        CJ
        CR
        CS
    end

    %% ── Stage 4: SOC Triage & Routing ─────────────────────
    CS --> PQ["Priority Queue"]
    PQ --> AR{"Action Router"}

    AR -->|"close"| CLOSE["Auto-Close Handler"]
    AR -->|"monitor"| MON["Monitor Pool"]
    AR -->|"escalate"| ESC["Escalation Handler"]
    AR -->|"investigate"| IQ["Investigation Queue"]

    subgraph S4["4 · SOC Triage & Routing"]
        PQ
        AR
        CLOSE
        MON
        ESC
        IQ
    end

    %% ── Stage 5: Investigation Pipeline ───────────────────
    IQ --> IP["Investigation Planner"]
    IP <-->|"reflection loop"| IPJ["Planner Judge"]
    IP --> HP["HostPlan + InvestigationTask[]"]
    HP --> TD["Task Dispatcher"]

    TD -->|parallel| SC["SysCollector Agent"]
    TD -->|parallel| TH["Threat Hunter Agent"]
    TD -->|parallel| FA["Forensic Agent"]
    TD -->|parallel| NET["Network Analyst Agent"]
    TD -->|parallel| IDA["Identity Analyst Agent"]

    subgraph S5["5 · Investigation Pipeline"]
        IP
        IPJ
        HP
        TD
        SC
        TH
        FA
        NET
        IDA
    end

    %% ── Stage 6: Evidence Aggregation & Verdict ───────────
    SC --> EA["Evidence Aggregator"]
    TH --> EA
    FA --> EA
    NET --> EA
    IDA --> EA
    EA --> HI["HostInvestigation"]

    subgraph S6["6 · Evidence Aggregation & Verdict"]
        EA
        HI
    end

    %% ── Styling ───────────────────────────────────────────
    style WZ fill:#1a1a2e,color:#fff
    style CLOSE fill:#2d6a4f,color:#fff
    style MON fill:#b08968,color:#fff
    style ESC fill:#d62828,color:#fff
    style IQ fill:#457b9d,color:#fff
    style HI fill:#6a4c93,color:#fff
```

---

## Pipeline Stages

### 1. Alert Ingestion

Fetches raw alerts from Wazuh/OpenSearch and normalizes them into a consistent schema. Alerts are grouped by host for downstream parallel processing.

| | |
|---|---|
| **Input** | Raw OpenSearch hits from `wazuh-alerts-4.x-*` |
| **Output** | `NormalizedAlert[]` grouped by host |
| **Code** | `src/tools/alert_tools.py`, `src/models/alerts.py` |

Key functions: `get_latest_24h_alerts_wazuh()`, `normalize_alerts_batch()`, `group_alerts_by_host()`

### 2. Observation Extraction

An Agent + Judge reflection loop converts normalized alerts into structured observations. The Judge validates alert ID exhaustiveness, entity accuracy, temporal consistency, and merge rules before approving.

| | |
|---|---|
| **Input** | `NormalizedAlert[]` |
| **Output** | `IncidentObservationResultV2` (observations + dropped alerts) |
| **Reflection** | Agent drafts → Judge validates → feedback loop until `VALIDATION_PASSED` |
| **Code** | `src/graphs/observation/` |

### 3. Case Building

The Case Builder groups observations into triage-ready cases. Each host is processed independently via LangGraph `Send()` fan-out. The Judge validates alert coverage, clustering quality, and case completeness.

| | |
|---|---|
| **Input** | `IncidentObservationResultV2` |
| **Output** | `CaseBuildResult` containing `IncidentCaseSeed[]` |
| **Reflection** | Per-host Agent+Judge loop (recursion limit: 10) |
| **Code** | `src/graphs/case_builder/` |

Each `IncidentCaseSeed` includes a `recommended_action`: `close`, `monitor`, `investigate`, `escalate`, or `split`.

### 4. SOC Triage & Routing

A priority queue ranks cases by severity and type, then the action router dispatches each case to the appropriate handler based on its `recommended_action`.

| | |
|---|---|
| **Input** | `IncidentCaseSeed[]` |
| **Output** | Routed cases to their action handlers |
| **Code** | `src/graphs/triage/` *(planned)* |

**Action handlers:**

| Action | Handler | Behavior |
|---|---|---|
| `close` | Auto-Close | Documents rationale, closes the case |
| `monitor` | Monitor Pool | Watches for recurrence or evolution over time |
| `escalate` | Escalation Handler | Creates ticket, notifies human analyst |
| `investigate` | Investigation Queue | Forwards to the Investigation Pipeline |

### 5. Investigation Pipeline

The core autonomous investigation engine. A Planner Agent creates a structured investigation plan from the case, decomposes it into discrete tasks, and a dispatcher fans them out to specialized cybersecurity agents in parallel.

| | |
|---|---|
| **Input** | `IncidentCaseSeed` from the investigation queue |
| **Output** | `SpecialistFinding[]` from each agent |
| **Reflection** | Planner uses Agent+Judge loop; specialists are tool-calling agents |
| **Code** | `src/graphs/investigation/` *(planned)* |

**Investigation Planner** receives the case and produces:
- `HostPlan` — hypotheses, hunting objectives, evidence to collect, success criteria
- `InvestigationTask[]` — discrete tasks each tagged with a specialist agent type

**Task Dispatcher** uses LangGraph `Send()` to fan out tasks in parallel to:

| Agent | Specialty | Tools |
|---|---|---|
| **SysCollector** | Host inventory — hardware, OS, packages, ports, processes, network interfaces | `search_host_system_details()` (11 syscollector endpoints) |
| **Threat Hunter** | Historical log correlation, IOC hunting, TTP mapping in archives | `search_host_historical_logs()`, `list_available_log_search_fields()` |
| **Forensic** | File integrity changes, registry modifications, process tree analysis | `search_host_historical_logs()` (syscheck filters), syscollector (packages, processes) |
| **Network Analyst** | Network connections, lateral movement patterns, C2 indicators | `search_host_historical_logs()` (network filters), syscollector (ports, netaddr, netiface, netproto) |
| **Identity Analyst** | Authentication anomalies, privilege escalation, account compromise | `search_host_historical_logs()` (auth filters), syscollector (users, groups) |

### 6. Evidence Aggregation & Verdict

Collects findings from all specialist agents, correlates evidence against the original hypotheses, and produces a final investigation verdict.

| | |
|---|---|
| **Input** | `SpecialistFinding[]` + original `IncidentCaseSeed` + `HostPlan` |
| **Output** | `HostInvestigation` (verdict, confidence, next_actions) |
| **Code** | `src/graphs/investigation/aggregator.py` *(planned)* |

The verdict includes:
- **Verdict** — e.g., "True Positive - Compromised", "False Positive - Benign", "Inconclusive"
- **Confidence** — Low / Medium / High based on evidence quality
- **Next Actions** — containment steps, escalation, or further monitoring

---

## Core Objects

| Model | Module | Status | Description |
|---|---|---|---|
| `NormalizedAlert` | `src/models/alerts.py` | Implemented | Standardized Wazuh alert with rule, MITRE, and entity fields |
| `IncidentObservationV2` | `src/models/incidentV2.py` | Implemented | Structured observation extracted from alert cluster |
| `IncidentCaseSeed` | `src/models/case.py` | Implemented | Triage-ready case with severity, hypothesis, and recommended_action |
| `CaseBuildResult` | `src/models/case.py` | Implemented | Container for cases + unassigned alert IDs |
| `TriageDecision` | `src/models/triage.py` | Planned | Routing decision with priority score and rationale |
| `InvestigationTask` | `src/models/investigation.py` | Planned | Discrete task assigned to a specialist agent |
| `HostPlan` | `src/models/investigation.py` | Implemented | Investigation plan with hypotheses and evidence checklist |
| `SpecialistFinding` | `src/models/investigation.py` | Planned | Evidence and observations from a single specialist agent |
| `HostInvestigation` | `src/models/investigation.py` | Implemented | Final verdict with evidence, confidence, and next actions |

---

## Data Flow

```
Wazuh / OpenSearch (raw hits)
  → NormalizedAlert[]
    → IncidentObservationResultV2
      → CaseBuildResult ( IncidentCaseSeed[] )
        → TriageDecision[]
          ├── close    → Auto-Close Handler
          ├── monitor  → Monitor Pool
          ├── escalate → Escalation Handler
          └── investigate
                → HostPlan + InvestigationTask[]
                  → SpecialistFinding[] (5 agents in parallel)
                    → HostInvestigation (verdict + confidence + next_actions)
```

---

## Project Structure

```
src/
├── agents/
│   ├── guardrails.py                # Input/output validation
│   └── settings.py                  # LLM configuration per agent role
│
├── graphs/
│   ├── core/
│   │   └── reflection.py            # Reusable Agent+Judge reflection graph
│   │
│   ├── observation/                 # Stage 2
│   │   ├── agent.py                 # Observation extraction agent
│   │   ├── judge.py                 # Observation quality validator
│   │   └── pipeline.py              # Reflection loop orchestration
│   │
│   ├── case_builder/                # Stage 3
│   │   ├── agent.py                 # Case builder agent
│   │   ├── judge.py                 # Case quality validator
│   │   └── pipeline.py              # Per-host fan-out + reflection
│   │
│   ├── triage/                      # Stage 4 (planned)
│   │   └── router.py                # Priority queue + action routing
│   │
│   └── investigation/               # Stages 5–6 (planned)
│       ├── planner.py               # Investigation planner agent + judge
│       ├── dispatcher.py            # Task fan-out via Send()
│       ├── aggregator.py            # Evidence aggregation → verdict
│       └── agents/
│           ├── syscollector.py      # Host inventory specialist
│           ├── threat_hunter.py     # Log correlation & IOC hunting
│           ├── forensic.py          # File integrity & artifact analysis
│           ├── network.py           # Network traffic & lateral movement
│           └── identity.py          # Authentication & privilege analysis
│
├── models/
│   ├── alerts.py                    # NormalizedAlert
│   ├── case.py                      # IncidentCaseSeed, CaseBuildResult
│   ├── incident.py                  # IncidentFact (legacy)
│   ├── incidentV2.py                # IncidentObservationV2
│   ├── investigation.py             # HostPlan, HostInvestigation (+ planned models)
│   └── triage.py                    # TriageDecision (planned)
│
├── tools/
│   ├── alert_tools.py               # Wazuh alert fetching from OpenSearch
│   ├── connections.py               # OpenSearch & Wazuh API connection factories
│   └── host_tools.py                # Host log search & syscollector tools
│
└── wazuh/
    ├── api.py                       # WazuhAPIConnection, Syscollector client
    └── fields.py                    # 440+ searchable field definitions
```

---

## Configuration

| Variable | Description | Default |
|---|---|---|
| `WAZUH_API_HOST` | Wazuh Manager API host | — |
| `WAZUH_API_PORT` | Wazuh Manager API port | `55000` |
| `WAZUH_API_USER` | Wazuh API username | — |
| `WAZUH_API_PASSWORD` | Wazuh API password | — |
| `OPENSEARCH_HOST` | OpenSearch host for alert indices | — |
| `OPENSEARCH_PORT` | OpenSearch port | `9200` |
| `OPENSEARCH_USER` | OpenSearch username | — |
| `OPENSEARCH_PASSWORD` | OpenSearch password | — |
| `LLM_BASE_URL` | OpenAI-compatible LLM endpoint | — |
| `LLM_API_KEY` | LLM API key | — |

```bash
python main.py
```

---

## Design Principles

- **Reflection-first quality** — Every critical agent uses an Agent + Judge reflection loop. The agent drafts, the judge validates, and the loop continues until the output passes all checks.
- **Per-host parallelism** — Alerts are grouped by host and processed independently via LangGraph `Send()`, enabling concurrent execution across the entire fleet.
- **Zero hallucination** — All evidence must originate from tool calls (Wazuh API, OpenSearch queries). Agents are forbidden from inventing data.
- **Separation of concerns** — Extraction, construction, triage, and investigation are distinct pipeline stages with clean data contracts between them.
- **Graceful degradation** — Recursion limits are caught with best-effort extraction. A partially validated case is better than no case at all.
- **Specialist autonomy** — Each investigation agent operates independently with focused tools and prompts. The dispatcher coordinates; the agents decide how to investigate.

---

## License

MIT
