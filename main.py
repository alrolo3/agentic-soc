import asyncio
import json
import logging
import os
from datetime import datetime
from pathlib import Path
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
# ── Output directory ──────────────────────────────────────────────────────────

OUTPUT_DIR = Path("output")
OUTPUT_DIR.mkdir(exist_ok=True)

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
# ── JSON exporters ────────────────────────────────────────────────────────────

def export_normalized_alerts(normalized_alerts: list, output_dir: Path) -> Path:
    """
    Serialises the flat list of NormalizedAlert objects to JSON.
    Saved as: output/normalized_alerts.json
    """
    data = [a.model_dump(mode="json") for a in normalized_alerts]
    path = output_dir / "normalized_alerts.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"  ✓ normalized_alerts.json  ({len(data)} alerts)")
    return path


def export_case_results(case_results: list, output_dir: Path) -> Path:
    """
    Serialises the list of HostCaseResult objects to JSON.
    Saved as: output/case_results.json

    Each item in the array matches the HostCaseResult schema:
    {
        "host": str,
        "validation_passed": bool,
        "last_checker_feedback": str | null,
        "case_result": {
            "thinking_process": str,
            "cases": [ IncidentCaseSeed, ... ],
            "unassigned_ids": [ str, ... ],
            "build_notes": [ str, ... ]
        }
    }
    """
    data = []
    for r in case_results:
        data.append({
            "host": r.host,
            "validation_passed": r.validation_passed,
            "last_checker_feedback": r.last_checker_feedback,
            "case_result": r.case_result.model_dump(mode="json"),
        })

    path = output_dir / "case_results.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"  ✓ case_results.json       ({len(data)} hosts)")
    return path


def export_run_summary(
    normalized_alerts: list,
    case_results: list,
    output_dir: Path,
    started_at: datetime,
) -> Path:
    """
    Optional lightweight run-summary file for debugging / audit.
    Saved as: output/run_summary.json
    """
    total_cases   = sum(len(r.case_result.cases) for r in case_results)
    total_passed  = sum(1 for r in case_results if r.validation_passed)
    total_limited = len(case_results) - total_passed

    summary = {
        "run_at": started_at.isoformat(),
        "finished_at": datetime.now().isoformat(),
        "total_alerts": len(normalized_alerts),
        "total_hosts": len(case_results),
        "total_cases": total_cases,
        "validation_passed": total_passed,
        "recursion_limit_hit": total_limited,
        "hosts": [
            {
                "host": r.host,
                "alert_count": sum(
                    len(c.related_alert_ids)
                    for c in r.case_result.cases
                ) + len(r.case_result.unassigned_ids),
                "case_count": len(r.case_result.cases),
                "unassigned_count": len(r.case_result.unassigned_ids),
                "validation_passed": r.validation_passed,
                "max_severity": _max_severity(r.case_result.cases),
            }
            for r in case_results
        ],
    }

    path = output_dir / "run_summary.json"
    path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"  ✓ run_summary.json")
    return path


def _max_severity(cases: list) -> str | None:
    order = ["critical", "high", "medium", "low"]
    for s in order:
        if any(c.severity == s for c in cases):
            return s
    return None


# ── Main ──────────────────────────────────────────────────────────────────────

async def main() -> None:
    started_at = datetime.now()
    print(f"\n{'='*60}")
    print(f"  SOC Case Builder Pipeline")
    print(f"  Started: {started_at.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}\n")

    # ── Fetch & normalise ──────────────────────────────────────────────────
    print("► Fetching alerts from Wazuh...")
    alerts = get_latest_24h_alerts_wazuh()
    normalized_alerts = normalize_alerts_batch(alerts)

    grouped = group_alerts_by_host(normalized_alerts)
    print(f"  {len(normalized_alerts)} alerts across {len(grouped)} hosts:")
    for host, host_alerts in grouped.items():
        print(f"    {host}: {len(host_alerts)} alerts")

    # ── Run pipeline ───────────────────────────────────────────────────────
    print(f"\n► Running per-host reflection pipeline...")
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
    # ── Console summary ────────────────────────────────────────────────────
    print(f"\n► Results:")
    for r in case_results:
        status = "✓ PASSED" if r.validation_passed else "⚠ LIMIT"
        print(f"  {r.host}: {status} — {len(r.case_result.cases)} cases")
        if r.last_checker_feedback:
            print(f"    Pending feedback: {r.last_checker_feedback[:200]}...")

    # ── Export JSON files ──────────────────────────────────────────────────
    print(f"\n► Exporting JSON to ./{OUTPUT_DIR}/")
    export_normalized_alerts(normalized_alerts, OUTPUT_DIR)
    export_case_results(case_results, OUTPUT_DIR)
    export_run_summary(normalized_alerts, case_results, OUTPUT_DIR, started_at)

    print(f"\n  Open output/soc_viewer.html in your browser and load:")
    print(f"    • output/normalized_alerts.json")
    print(f"    • output/case_results.json")
    print(f"\n{'='*60}\n")


if __name__ == "__main__":
    asyncio.run(main())
