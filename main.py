import asyncio
import json
import logging
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

from src.graphs.case_builder.pipeline import run_soc_pipeline, HostCaseResult
from src.graphs.triage import run_triage
from src.models import normalize_alerts_batch, group_alerts_by_host
from src.models.case import IncidentCaseSeed
from src.models.triage import TriageResult
from src.graphs.triage.handlers import HandlerResult
from src.tools import get_latest_24h_alerts_wazuh

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)

OUTPUT_DIR = Path("output")


# ── Export helpers ────────────────────────────────────────────────────────────

def export_normalized_alerts(normalized_alerts: list, output_dir: Path) -> Path:
    """Serialise NormalizedAlert[] → output/normalized_alerts.json."""
    data = [a.model_dump(mode="json") for a in normalized_alerts]
    path = output_dir / "normalized_alerts.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    logger.info("  normalized_alerts.json  (%d alerts)", len(data))
    return path


def export_case_results(case_results: list[HostCaseResult], output_dir: Path) -> Path:
    """Serialise HostCaseResult[] → output/case_results.json."""
    data = [
        {
            "host": r.host,
            "validation_passed": r.validation_passed,
            "last_checker_feedback": r.last_checker_feedback,
            "case_result": r.case_result.model_dump(mode="json"),
        }
        for r in case_results
    ]
    path = output_dir / "case_results.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    logger.info("  case_results.json       (%d hosts)", len(data))
    return path


def export_triage_results(
    triage_result: TriageResult,
    handler_results: list[HandlerResult],
    output_dir: Path,
) -> Path:
    """Serialise triage decisions + handler outcomes → output/triage_results.json."""
    data = {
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
    }
    path = output_dir / "triage_results.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    logger.info("  triage_results.json     (%d decisions)", len(triage_result.decisions))
    return path


def export_run_summary(
    normalized_alerts: list,
    grouped: dict,
    case_results: list[HostCaseResult],
    triage_result: TriageResult,
    output_dir: Path,
    started_at: datetime,
) -> Path:
    """Serialise a lightweight run summary → output/run_summary.json."""
    total_cases = sum(len(r.case_result.cases) for r in case_results)
    total_passed = sum(1 for r in case_results if r.validation_passed)

    summary = {
        "run_at": started_at.isoformat(),
        "finished_at": datetime.now().isoformat(),
        "stage_1": {
            "total_alerts": len(normalized_alerts),
            "hosts": len(grouped),
        },
        "stage_2": {
            "total_cases": total_cases,
            "hosts_processed": len(case_results),
            "validation_passed": total_passed,
            "recursion_limit_hit": len(case_results) - total_passed,
            "hosts": [
                {
                    "host": r.host,
                    "alert_count": (
                        sum(len(c.related_alert_ids) for c in r.case_result.cases)
                        + len(r.case_result.unassigned_ids)
                    ),
                    "case_count": len(r.case_result.cases),
                    "unassigned_count": len(r.case_result.unassigned_ids),
                    "validation_passed": r.validation_passed,
                    "max_severity": _max_severity(r.case_result.cases),
                }
                for r in case_results
            ],
        },
        "stage_3": {
            "total_decisions": len(triage_result.decisions),
            "investigate": len(triage_result.investigate_queue),
            "escalate": len(triage_result.escalate_queue),
            "monitor": len(triage_result.monitor_queue),
            "close": len(triage_result.close_queue),
        },
    }
    path = output_dir / "run_summary.json"
    path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    logger.info("  run_summary.json")
    return path


def _max_severity(cases: list[IncidentCaseSeed]) -> str | None:
    """Return the highest severity present in a list of cases."""
    order = ["critical", "high", "medium", "low"]
    for s in order:
        if any(c.severity == s for c in cases):
            return s
    return None


# ── Console formatting ───────────────────────────────────────────────────────

ACTION_ICONS = {
    "investigate": "\U0001f50d",
    "escalate": "\U0001f6a8",
    "monitor": "\U0001f441",
    "close": "\u2705",
}


def print_banner(started_at: datetime) -> None:
    print(f"\n{'=' * 60}")
    print("  Autonomous Agentic SOC Pipeline")
    print(f"  Started: {started_at.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'=' * 60}\n")


def print_triage_results(
    triage_result: TriageResult,
    handler_results: list[HandlerResult],
) -> None:
    print(f"\n{'=' * 70}")
    print("TRIAGE RESULTS (sorted by priority)")
    print("=" * 70)

    for d in triage_result.sorted_by_priority:
        icon = ACTION_ICONS.get(d.action, "?")
        print(f"  {icon} [{d.priority_score:3d}] {d.action.upper():11s} {d.host} / {d.case_id}")
        print(f"       {d.rationale}")

    print(f"\n{'-' * 70}")
    print("HANDLER OUTCOMES")
    print("-" * 70)

    for hr in handler_results:
        tag = "OK" if hr.success else "FAIL"
        print(f"  [{tag}] {hr.action.upper():11s} {hr.case_id} — {hr.detail[:120]}")


def print_case_summary(case_results: list[HostCaseResult]) -> None:
    print("\nCase Builder results:")
    for r in case_results:
        status = "PASSED" if r.validation_passed else "LIMIT"
        print(f"  {r.host}: {status} — {len(r.case_result.cases)} cases")
        if r.last_checker_feedback:
            print(f"    Pending feedback:")
            for line in r.last_checker_feedback.splitlines() or [r.last_checker_feedback]:
                print(f"      {line}")


# ── Main ─────────────────────────────────────────────────────────────────────

async def main() -> None:
    OUTPUT_DIR.mkdir(exist_ok=True)
    started_at = datetime.now()
    print_banner(started_at)

    # ── Stage 1: Alert Ingestion ─────────────────────────────────────────
    logger.info("Stage 1 — Fetching and normalising alerts...")

    alerts = get_latest_24h_alerts_wazuh()
    normalized_alerts = normalize_alerts_batch(alerts)
    grouped = group_alerts_by_host(normalized_alerts)

    logger.info(
        "Ingested %d alerts across %d hosts.",
        len(normalized_alerts),
        len(grouped),
    )
    for host, host_alerts in grouped.items():
        logger.info("  %s -> %d alerts", host, len(host_alerts))

    # ── Stage 2: Case Building ───────────────────────────────────────────
    logger.info("Stage 2 — Running Case Builder pipeline...")

    case_results = await run_soc_pipeline(normalized_alerts)

    total_cases = sum(len(r.case_result.cases) for r in case_results)
    logger.info(
        "Case Builder produced %d cases from %d hosts.",
        total_cases,
        len(case_results),
    )
    print_case_summary(case_results)

    # ── Stage 3: SOC Triage & Routing ────────────────────────────────────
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
    print_triage_results(triage_result, handler_results)

    # ── Investigation queue (input for Stage 4) ──────────────────────────
    investigate_cases = [
        hr.metadata["case_data"]
        for hr in handler_results
        if hr.action == "investigate" and hr.success
    ]
    if investigate_cases:
        print(f"\n-> {len(investigate_cases)} case(s) queued for investigation (Stage 4).")

    # ── Export ────────────────────────────────────────────────────────────
    logger.info("Exporting JSON to ./%s/", OUTPUT_DIR)
    export_normalized_alerts(normalized_alerts, OUTPUT_DIR)
    export_case_results(case_results, OUTPUT_DIR)
    export_triage_results(triage_result, handler_results, OUTPUT_DIR)
    export_run_summary(
        normalized_alerts, grouped, case_results, triage_result, OUTPUT_DIR, started_at,
    )

    print(f"\n{'=' * 60}")
    print(f"  Pipeline complete. Output in ./{OUTPUT_DIR}/")
    print(f"{'=' * 60}\n")


if __name__ == "__main__":
    asyncio.run(main())
