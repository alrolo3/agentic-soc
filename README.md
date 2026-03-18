# SOC Agentic Pipeline

This repository documents a staged SOC workflow that transforms raw Wazuh alerts into structured facts, incident case seeds, and operational triage outcomes.

## High-level workflow

```mermaid
flowchart TD

    A[Raw Wazuh Alerts] --> B[Normalizer]
    B --> C[NormalizedAlert list]

    C --> D[Fact Extractor Agent]
    D --> E[FactExtractionResult]

    E --> E1[IncidentFact list]
    E --> E2[consumed_alert_ids]
    E --> E3[dropped_alert_ids]
    E --> E4[extraction_notes]

    E1 --> F[Case Builder Agent]
    F --> G[CaseBuildResult]

    G --> G1[IncidentCaseSeed list]
    G --> G2[unassigned_fact_ids]
    G --> G3[build_notes]

    G1 --> H[SOC Triage Agent]
    H --> I1[Close as benign]
    H --> I2[Monitor]
    H --> I3[Investigate]
    H --> I4[Escalate]
    H --> I5[Split into subcases]

    I3 --> J[Specialist Investigation Agents]
    I5 --> J

    subgraph INPUT["1. Input Preparation"]
        B
        C
    end

    subgraph FACTS["2. Fact Extraction"]
        D
        E
        E1
        E2
        E3
        E4
    end

    subgraph CASES["3. Case Construction"]
        F
        G
        G1
        G2
        G3
    end

    subgraph TRIAGE["4. Operational Decision"]
        H
        I1
        I2
        I3
        I4
        I5
    end

    subgraph INVESTIGATION["5. Specialist Investigation"]
        J
    end
```

## Pipeline stages

- **Input Preparation**: raw Wazuh alerts are normalized into a consistent `NormalizedAlert` schema.
- **Fact Extraction**: the Fact Extractor Agent converts normalized alerts into structured `IncidentFact` objects and records which alerts were consumed or dropped.
- **Case Construction**: the Case Builder Agent groups facts into `IncidentCaseSeed` objects suitable for case-level reasoning.
- **Operational Decision**: the SOC Triage Agent decides whether to close, monitor, investigate, escalate, or split the case.
- **Specialist Investigation**: domain-specific agents handle deeper host, identity, or multi-stage investigations.

## Core objects

- `NormalizedAlert`
- `FactExtractionResult`
- `IncidentFact`
- `CaseBuildResult`
- `IncidentCaseSeed`

## Notes

This design keeps **fact extraction**, **case construction**, and **triage** separated on purpose:
- the extractor identifies observable facts,
- the builder groups facts into candidate cases,
- the triage layer decides what operational action to take.
