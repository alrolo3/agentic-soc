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
    NA --> GH["Group by Host"]

    subgraph S1["1 · Alert Ingestion"]
        AF
        NR
        NA
        GH
    end

    %% ── Stage 2: Case Building ──────────────────────────
    GH -->|"per-host fan-out via Send()"| CB["Case Builder Agent"]
    CB <-->|"reflection loop"| CJ["Case Builder Judge"]
    CB --> CR["CaseBuildResult"]
    CR --> CS["IncidentCaseSeed[]"]

    subgraph S2["2 · Case Building"]
        CB
        CJ
        CR
        CS
    end

    %% ── Stage 3: SOC Triage & Routing ─────────────────────
    CS --> PQ["Priority Queue"]
    PQ --> AR{"Action Router"}

    AR -->|"close"| CLOSE["Auto-Close Handler"]
    AR -->|"monitor"| MON["Monitor Pool"]
    AR -->|"escalate"| ESC["Escalation Handler"]
    AR -->|"investigate"| IQ["Investigation Queue"]

    subgraph S3["3 · SOC Triage & Routing"]
        PQ
        AR
        CLOSE
        MON
        ESC
        IQ
    end

    %% ── Stage 4: Investigation Pipeline ───────────────────
    IQ --> IP["Investigation Planner"]
    IP <-->|"reflection loop"| IPJ["Planner Judge"]
    IPJ <-->|"document retrieval"| RAG["RAG Agent"]
    IP --> HP["HostPlan + InvestigationTask[]"]
    HP --> TD["Task Dispatcher"]

    TD -->|parallel| SC["SysCollector Agent"]
    TD -->|parallel| TH["Threat Hunter Agent"]
    TD -->|parallel| FA["Forensic Agent"]
    TD -->|parallel| NET["Network Analyst Agent"]
    TD -->|parallel| IDA["Identity Analyst Agent"]

    subgraph S4["4 · Investigation Pipeline"]
        IP
        IPJ
        RAG
        HP
        TD
        SC
        TH
        FA
        NET
        IDA
    end

    %% ── Stage 5: IoC Swarm ──────────────────────────────
    SC --> SB["Shared Evidence Board"]
    TH --> SB
    FA --> SB
    NET --> SB
    IDA --> SB

    SB --> IOC_EX["IoC Extractor Agent"]
    IOC_EX -->|"extracted IoCs"| IOC_EN["IoC Enrichment Agent"]
    IOC_EN -->|"enriched IoCs"| SB
    IOC_EN -->|"new leads"| TD

    subgraph S5["5 · IoC Swarm"]
        SB
        IOC_EX
        IOC_EN
    end

    %% ── Stage 6: Evidence Aggregation & Verdict ───────────
    SB --> EA["Evidence Aggregator"]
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

Fetches raw alerts from Wazuh/OpenSearch, normalizes them into a consistent schema, and groups them by host for downstream parallel processing.

| | |
|---|---|
| **Input** | Raw OpenSearch hits from `wazuh-alerts-4.x-*` |
| **Output** | `NormalizedAlert[]` grouped by host |
| **Code** | `src/tools/alert_tools.py`, `src/models/alerts.py` |

Key functions: `get_latest_24h_alerts_wazuh()`, `normalize_alerts_batch()`, `group_alerts_by_host()`

### 2. Case Building

The Case Builder receives normalized alerts directly and groups them into triage-ready cases. Each host is processed independently via LangGraph `Send()` fan-out. The Agent + Judge reflection loop validates alert coverage, entity accuracy, temporal consistency, case quality, and clustering rules across 5 validation blocks.

| | |
|---|---|
| **Input** | `NormalizedAlert[]` per host |
| **Output** | `HostCaseResult[]` containing `CaseBuildResult` (`IncidentCaseSeed[]`) |
| **Reflection** | Per-host Agent + Judge loop (recursion limit: 10, graceful degradation) |
| **Code** | `src/graphs/case_builder/`, `src/graphs/core/reflection.py` |

Each `IncidentCaseSeed` includes a `recommended_action`: `close`, `monitor`, `investigate`, `escalate`, or `split`.

**Judge validation blocks:**
1. Alert ID coverage — no orphans, no duplicates, no hallucinated IDs
2. Entity accuracy — hosts, users, IPs, files, processes match source alerts
3. Temporal consistency — time windows align with related alerts
4. Case quality — title/summary length, hypothesis presence, benign explanation
5. Clustering rules — no noise merging, no weak links, severity consistency

### 3. SOC Triage & Routing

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

### 4. Investigation Pipeline

The core autonomous investigation engine. A Planner Agent creates a structured investigation plan from the case, decomposes it into discrete tasks, and a dispatcher fans them out to specialized cybersecurity agents in parallel. Specialist findings flow into a shared evidence board used by the IoC Swarm (Stage 5).

| | |
|---|---|
| **Input** | `IncidentCaseSeed` from the investigation queue |
| **Output** | `SpecialistFinding[]` posted to the Shared Evidence Board |
| **Reflection** | Planner uses Agent + Judge loop; Judge has access to a RAG agent for document retrieval |
| **Code** | `src/graphs/investigation/` *(planned)* |

**Investigation Planner** receives the case and produces:
- `HostPlan` — hypotheses (must include a benign option), hunting objectives, evidence to collect, success criteria
- `InvestigationTask[]` — discrete tasks each tagged with a specialist agent type

**Planner Judge** validates the investigation plan and can query a **RAG Agent** to retrieve relevant documents (playbooks, threat intelligence reports, SOPs) to assess whether the plan covers known attack patterns and follows established procedures.

**Task Dispatcher** uses LangGraph `Send()` to fan out tasks in parallel to:

| Agent | Specialty | Tools |
|---|---|---|
| **SysCollector** | Host inventory — hardware, OS, packages, ports, processes, network interfaces | `search_host_system_details()` (11 syscollector endpoints) |
| **Threat Hunter** | Historical log correlation, IOC hunting, TTP mapping in archives | `search_host_historical_logs()`, `list_available_log_search_fields()` |
| **Forensic** | File integrity changes, registry modifications, process tree analysis | `search_host_historical_logs()` (syscheck filters), syscollector (packages, processes) |
| **Network Analyst** | Network connections, lateral movement patterns, C2 indicators | `search_host_historical_logs()` (network filters), syscollector (ports, netaddr, netiface, netproto) |
| **Identity Analyst** | Authentication anomalies, privilege escalation, account compromise | `search_host_historical_logs()` (auth filters), syscollector (users, groups) |

### 5. IoC Swarm

A swarm architecture that continuously extracts and enriches Indicators of Compromise as investigation findings arrive. Unlike the parallel-and-collect pattern of Stage 4, the IoC Swarm operates as a feedback loop — enrichment results can trigger new specialist tasks, creating an iterative investigation cycle.

| | |
|---|---|
| **Input** | `SpecialistFinding[]` on the Shared Evidence Board |
| **Output** | Enriched IoCs fed back to the board; new leads dispatched to specialists |
| **Code** | `src/graphs/investigation/ioc_swarm/` *(planned)* |

**Shared Evidence Board** — a central state store where all specialist agents post findings and the IoC agents read/write. Acts as the coordination backbone for the swarm.

**IoC Extractor Agent** scans specialist findings and extracts indicators:
- IP addresses, domains, URLs, file hashes (MD5/SHA1/SHA256)
- Email addresses, registry keys, process names, certificate thumbprints
- MITRE ATT&CK technique IDs, CVE references

**IoC Enrichment Agent** checks extracted IoCs against external threat intelligence sources:
- VirusTotal, AbuseIPDB, MISP, OTX AlienVault, Shodan
- Correlates matches back to the investigation — confirms or disproves hypotheses
- When enrichment reveals new leads (e.g., a C2 domain resolving to additional IPs), it dispatches new tasks back to the Task Dispatcher, triggering further specialist investigation

| Agent | Role | Sources |
|---|---|---|
| **IoC Extractor** | Parse findings → structured IoCs | Specialist findings on the Shared Evidence Board |
| **IoC Enrichment** | Check IoCs against external intel, feed back results and new leads | VirusTotal, AbuseIPDB, MISP, OTX, Shodan |

### 6. Evidence Aggregation & Verdict

Collects all findings from the Shared Evidence Board — specialist results, extracted IoCs, and enrichment data — correlates evidence against the original hypotheses, and produces a final investigation verdict.

| | |
|---|---|
| **Input** | Shared Evidence Board contents + original `IncidentCaseSeed` + `HostPlan` |
| **Output** | `HostInvestigation` (verdict, confidence, next_actions, IoCs) |
| **Code** | `src/graphs/investigation/aggregator.py` *(planned)* |

The verdict includes:
- **Verdict** — e.g., "True Positive - Compromised", "False Positive - Benign", "Inconclusive"
- **Confidence** — Low / Medium / High based on evidence quality and IoC enrichment matches
- **IoCs** — confirmed indicators with enrichment context and source attribution
- **Next Actions** — containment steps, escalation, or further monitoring

---

## Core Objects

| Model | Module | Status | Description |
|---|---|---|---|
| `NormalizedAlert` | `src/models/alerts.py` | Implemented | Standardized Wazuh alert with rule, MITRE, and entity fields |
| `IncidentCaseSeed` | `src/models/case.py` | Implemented | Triage-ready case with severity, hypothesis, and recommended_action |
| `CaseBuildResult` | `src/models/case.py` | Implemented | Container for cases + unassigned alert IDs + build notes |
| `HostCaseResult` | `src/graphs/case_builder/pipeline.py` | Implemented | Per-host wrapper with validation status and checker feedback |
| `HostPlan` | `src/models/investigation.py` | Implemented | Investigation plan with hypotheses and evidence checklist |
| `HostInvestigation` | `src/models/investigation.py` | Implemented | Final verdict with evidence, confidence, and next actions |
| `TriageDecision` | `src/models/triage.py` | Planned | Routing decision with priority score and rationale |
| `InvestigationTask` | `src/models/investigation.py` | Planned | Discrete task assigned to a specialist agent |
| `SpecialistFinding` | `src/models/investigation.py` | Planned | Evidence and observations from a single specialist agent |
| `ExtractedIoC` | `src/models/ioc.py` | Planned | Structured indicator (IP, hash, domain, etc.) extracted from findings |
| `EnrichedIoC` | `src/models/ioc.py` | Planned | IoC with threat intel context from external sources |

---

## Data Flow

```
Wazuh / OpenSearch (raw hits)
  → NormalizedAlert[] (grouped by host)
    → CaseBuildResult ( IncidentCaseSeed[] )
      → TriageDecision[]
        ├── close    → Auto-Close Handler
        ├── monitor  → Monitor Pool
        ├── escalate → Escalation Handler
        └── investigate
              → HostPlan + InvestigationTask[]
                → SpecialistFinding[] (5 agents in parallel)
                  → Shared Evidence Board
                    → IoC Extractor → IoC Enrichment ⟲ (feedback loop → new leads)
                      → Evidence Aggregator
                        → HostInvestigation (verdict + confidence + IoCs + next_actions)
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
│   ├── case_builder/                # Stage 2
│   │   ├── agent.py                 # Case builder agent
│   │   ├── judge.py                 # Case quality validator (5 blocks)
│   │   └── pipeline.py              # Per-host fan-out + reflection
│   │
│   ├── triage/                      # Stage 3 (planned)
│   │   └── router.py                # Priority queue + action routing
│   │
│   └── investigation/               # Stages 4–6 (planned)
│       ├── planner.py               # Investigation planner agent + judge
│       ├── dispatcher.py            # Task fan-out via Send()
│       ├── aggregator.py            # Evidence aggregation → verdict
│       ├── agents/
│       │   ├── syscollector.py      # Host inventory specialist
│       │   ├── threat_hunter.py     # Log correlation & IOC hunting
│       │   ├── forensic.py          # File integrity & artifact analysis
│       │   ├── network.py           # Network traffic & lateral movement
│       │   └── identity.py          # Authentication & privilege analysis
│       └── ioc_swarm/               # Stage 5: IoC feedback loop
│           ├── evidence_board.py    # Shared state store for findings
│           ├── extractor.py         # IoC extraction from findings
│           └── enrichment.py        # External threat intel lookups
│
├── models/
│   ├── alerts.py                    # NormalizedAlert
│   ├── case.py                      # IncidentCaseSeed, CaseBuildResult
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
- **Separation of concerns** — Ingestion, case building, triage, and investigation are distinct pipeline stages with clean data contracts between them.
- **Graceful degradation** — Recursion limits are caught with best-effort extraction. A partially validated case is better than no case at all.
- **Specialist autonomy** — Each investigation agent operates independently with focused tools and prompts. The dispatcher coordinates; the agents decide how to investigate.

---

## License

MIT
