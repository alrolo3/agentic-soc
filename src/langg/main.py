import asyncio
import json
import json
import os
import tempfile
from dotenv import load_dotenv
from langchain_core.runnables.graph import MermaidDrawMethod

load_dotenv()

from src.langg.alerts_lg import group_alerts_by_host
from src.langg.case_reflection import run_soc_pipeline
from src.langg.observation_reflection import run_extract_incident_observations, reflection_app
from src.models import normalize_alerts_batch
from src.soc_agents.guardrails import validate_extraction_consistency
from src.tools import get_latest_24h_alerts_wazuh


async def main() -> None:

    # ── Visualizar el grafo ────────────────────────────────────────────────
    print(reflection_app.get_graph(xray=True).draw_mermaid())


    # ── Pipeline ───────────────────────────────────────────────────────────
    alerts = get_latest_24h_alerts_wazuh()
    normalized_alerts = normalize_alerts_batch(alerts)

    normalized_alerts_groups = group_alerts_by_host(normalized_alerts)

    print(normalized_alerts)

    for host, host_alerts in normalized_alerts_groups.items():
        print(f"{host} -> {len(host_alerts)} alertas")

    case_results = await run_soc_pipeline(normalized_alerts)

    for r in case_results:
        status = "✓ PASSED" if r.validation_passed else "⚠ LIMIT"
        print(f"{r.host}: {status} — {len(r.case_result.cases)} cases")
        if r.last_checker_feedback:
            print(f"  Pending feedback: {r.last_checker_feedback[:200]}...")

        json_text = json.dumps(
            [case.model_dump(mode="json") for case in r.case_result.cases],
            indent=2,
            ensure_ascii=False,
        )

        print(f"HOST {r.host} CASES:")
        print(r.case_result.thinking_process)
        print(r.case_result.build_notes)
        print(r.case_result.unassigned_ids)
        print(json_text)
        print("------------------------------------")

if __name__ == "__main__":
    asyncio.run(main())