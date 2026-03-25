import asyncio
import json
import logging
import os
from dotenv import load_dotenv

load_dotenv()

from src.graphs.case_builder.pipeline import run_soc_pipeline
from src.graphs.triage import run_triage
from src.models import normalize_alerts_batch, group_alerts_by_host
from src.tools import get_latest_24h_alerts_wazuh

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)


async def main() -> None:

    # ── Stage 1: Alert Ingestion ─────────────────────────────────────────────
    logger.info("Stage 1 — Fetching and normalising alerts...")

    alerts = get_latest_24h_alerts_wazuh()
    normalized_alerts = normalize_alerts_batch(alerts)
    normalized_alerts_groups = group_alerts_by_host(normalized_alerts)

    logger.info("Ingested %d alerts across %d hosts.", len(normalized_alerts), len(normalized_alerts_groups))
    for host, host_alerts in normalized_alerts_groups.items():
        logger.info("  %s → %d alerts", host, len(host_alerts))

    # ── Stage 2: Case Building ───────────────────────────────────────────────
    logger.info("Stage 2 — Running Case Builder pipeline...")

    case_results = await run_soc_pipeline(normalized_alerts)

    total_cases = 0
    for r in case_results:
        status = "PASSED" if r.validation_passed else "LIMIT"
        n_cases = len(r.case_result.cases)
        total_cases += n_cases
        logger.info("  %s: %s — %d cases", r.host, status, n_cases)

    logger.info("Case Builder produced %d cases from %d hosts.", total_cases, len(case_results))

    # ── Stage 3: SOC Triage & Routing ────────────────────────────────────────
    logger.info("Stage 3 — Running Triage & Routing...")

    triage_result, handler_results = run_triage(case_results)

    logger.info(
        "Triage complete: %d decisions — %d investigate, %d escalate, %d monitor, %d close",
        len(triage_result.decisions),
        len(triage_result.investigate_queue),
        len(triage_result.escalate_queue),
        len(triage_result.monitor_queue),
        len(triage_result.close_queue),
    )

    print("\n" + "=" * 70)
    print("TRIAGE RESULTS (sorted by priority)")
    print("=" * 70)

    for d in triage_result.sorted_by_priority:
        icon = {"investigate": "🔍", "escalate": "🚨", "monitor": "👁", "close": "✅"}.get(d.action, "?")
        print(f"  {icon} [{d.priority_score:3d}] {d.action.upper():11s} {d.host} / {d.case_id}")
        print(f"       {d.rationale}")

    print("\n" + "-" * 70)
    print("HANDLER OUTCOMES")
    print("-" * 70)

    for hr in handler_results:
        status = "OK" if hr.success else "FAIL"
        print(f"  [{status}] {hr.action.upper():11s} {hr.case_id} — {hr.detail[:120]}")

    # ── Investigation queue (input for Stage 4) ──────────────────────────────
    investigate_cases = [
        hr.metadata["case_data"]
        for hr in handler_results
        if hr.action == "investigate" and hr.success
    ]
    if investigate_cases:
        print(f"\n→ {len(investigate_cases)} case(s) queued for investigation (Stage 4).")

    # ── Export ────────────────────────────────────────────────────────────────
    os.makedirs("output", exist_ok=True)

    with open("output/normalized_alerts.json", "w") as f:
        json.dump(
            [a.model_dump(mode="json") for a in normalized_alerts],
            f, indent=2, ensure_ascii=False,
        )

    with open("output/case_results.json", "w") as f:
        json.dump(
            [r.model_dump(mode="json") for r in case_results],
            f, indent=2, ensure_ascii=False,
        )

    with open("output/triage_results.json", "w") as f:
        json.dump(
            {
                "decisions": [d.model_dump(mode="json") for d in triage_result.sorted_by_priority],
                "handler_results": [
                    {
                        "case_id": hr.case_id,
                        "action": hr.action,
                        "success": hr.success,
                        "detail": hr.detail,
                    }
                    for hr in handler_results
                ],
                "summary": {
                    "total": len(triage_result.decisions),
                    "investigate": len(triage_result.investigate_queue),
                    "escalate": len(triage_result.escalate_queue),
                    "monitor": len(triage_result.monitor_queue),
                    "close": len(triage_result.close_queue),
                },
            },
            f, indent=2, ensure_ascii=False,
        )

    with open("output/run_summary.json", "w") as f:
        json.dump(
            {
                "stage_1": {
                    "total_alerts": len(normalized_alerts),
                    "hosts": len(normalized_alerts_groups),
                },
                "stage_2": {
                    "total_cases": total_cases,
                    "hosts_processed": len(case_results),
                    "validation_passed": sum(1 for r in case_results if r.validation_passed),
                },
                "stage_3": {
                    "total_decisions": len(triage_result.decisions),
                    "investigate": len(triage_result.investigate_queue),
                    "escalate": len(triage_result.escalate_queue),
                    "monitor": len(triage_result.monitor_queue),
                    "close": len(triage_result.close_queue),
                },
            },
            f, indent=2, ensure_ascii=False,
        )

    logger.info("Output written to output/")


if __name__ == "__main__":
    asyncio.run(main())
