"""
Planner guardrails.

Provides input and output guardrails for the Planner agent:

* :func:`planner_input_guardrail` — rejects runs where the host is empty or
  has no associated alerts.
* :func:`planner_output_guardrail` — validates that the produced
  :class:`~src.models.investigation.HostPlan` references only real alert IDs
  and does not invent IP addresses.
"""

import re
from typing import Counter, Any

from agents import Agent, RunContextWrapper, input_guardrail, output_guardrail
from agents import GuardrailFunctionOutput

from src.models.alerts import NormalizedAlert
from src.models.incidentV2 import IncidentObservationResultV2
from src.models.investigation import HostPlan, PlannerHostContext


def extract_known_ips(alerts: list[NormalizedAlert]) -> set[str]:
    """Return all IP addresses present in the serialised alert data."""
    ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    ips: set[str] = set()
    for alert in alerts:
        ips.update(ip_pattern.findall(str(alert.model_dump())))
    return ips


@input_guardrail(run_in_parallel=False)
async def planner_input_guardrail(
    ctx: RunContextWrapper[PlannerHostContext],
    agent: Agent,
    input_data,
) -> GuardrailFunctionOutput:
    """Reject planner runs with an empty host or no alerts."""
    host = ctx.context.host
    alerts = ctx.context.alerts

    if not host or not host.strip():
        return GuardrailFunctionOutput(
            output_info={"reason": "host is empty"},
            tripwire_triggered=True,
        )

    if not alerts:
        return GuardrailFunctionOutput(
            output_info={
                "reason": "alerts list is empty",
                "host": host,
            },
            tripwire_triggered=True,
        )

    return GuardrailFunctionOutput(
        output_info={
            "host": host,
            "alert_count": len(alerts),
        },
        tripwire_triggered=False,
    )


@output_guardrail
async def planner_output_guardrail(
    ctx: RunContextWrapper[PlannerHostContext],
    agent: Agent,
    output: HostPlan,
) -> GuardrailFunctionOutput:
    """Validate that the HostPlan references real alert IDs and known IPs only."""
    expected_host = ctx.context.host
    alerts = ctx.context.alerts

    if output.host != expected_host:
        return GuardrailFunctionOutput(
            output_info={
                "reason": "returned host does not match requested host",
                "expected_host": expected_host,
                "returned_host": output.host,
            },
            tripwire_triggered=True,
        )

    valid_alert_ids = {alert.alert_id for alert in alerts}
    invalid_triggering_alerts = [
        ref for ref in output.triggering_alerts if ref not in valid_alert_ids
    ]

    if invalid_triggering_alerts:
        return GuardrailFunctionOutput(
            output_info={
                "reason": (
                    "triggering_alerts must contain only exact alert_id values "
                    "from alerts_for_host"
                ),
                "invalid_triggering_alerts": invalid_triggering_alerts,
                "valid_alert_ids": sorted(valid_alert_ids),
            },
            tripwire_triggered=True,
        )

    known_ips = extract_known_ips(alerts)
    summary_ips = set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", output.alert_summary))
    invented_ips = [ip for ip in summary_ips if ip not in known_ips]

    if invented_ips:
        return GuardrailFunctionOutput(
            output_info={
                "reason": "alert_summary contains IPs not present in source alerts",
                "invented_ips": invented_ips,
            },
            tripwire_triggered=True,
        )

    return GuardrailFunctionOutput(
        output_info={
            "host": expected_host,
            "validated": True,
        },
        tripwire_triggered=False,
    )


def validate_extraction_consistency(input_alerts: list[NormalizedAlert], extraction: IncidentObservationResultV2):
    input_ids = {alert.alert_id for alert in input_alerts}

    extracted_ids = set()
    for observation in extraction.observations:
        extracted_ids.update(observation.related_alert_ids)

    dropped_ids = set(extraction.dropped_alert_ids)

    # 1. Check for hallucinated IDs
    hallucinated = (extracted_ids | dropped_ids) - input_ids
    if hallucinated:
        print(f"LLM hallucinated alert IDs: {hallucinated}")
       # raise ValueError(f"LLM hallucinated alert IDs: {hallucinated}")

    # 2. Check for missing/orphaned IDs
    missing = input_ids - (extracted_ids | dropped_ids)
    if missing:
        print(f"LLM missed these alert IDs entirely: {missing}")
        #raise ValueError(f"LLM missed these alert IDs entirely: {missing}")

    # 3. Check for duplicates between facts and dropped
    overlap = extracted_ids.intersection(dropped_ids)
    if overlap:
        print(f"Alert IDs cannot be both facts and dropped: {overlap}")
        #raise ValueError(f"Alert IDs cannot be both facts and dropped: {overlap}")
