import asyncio
import json
import json as _json

from agents import Runner

from src.models import NormalizedAlert, FactExtractionResult
from src.models.alerts import normalize_alerts_batch
from src.soc_agents import DebugRunHooks
from src.soc_agents.fact_extractor import fact_extractor_agent
from src.soc_agents.fact_extractorV2 import fact_extractor_agentV2
from src.tools import get_latest_24h_alerts_wazuh



async def run_extract_incident_facts() -> FactExtractionResult:
    """Run the incident extraction pipeline."""

    alerts = get_latest_24h_alerts_wazuh()
    normalized_alerts = normalize_alerts_batch(alerts)

    payload_input = {
        "normalized_alerts": [a.model_dump(mode="json") for a in normalized_alerts],
    }

    result = await Runner.run(
        fact_extractor_agentV2,
        input=json.dumps(payload_input, ensure_ascii=False, indent=2),
        #context=PlannerHostContext(host=host, alerts=alerts),
        hooks=DebugRunHooks(),
        max_turns=8,
    )
    return result.final_output


    return json.dumps(payload, ensure_ascii=False, indent=2)



async def main() -> None:
    """Lightweight CLI smoke-test: fetch alerts and query syscollector."""

    alerts = get_latest_24h_alerts_wazuh()
    print("Total alerts processed: ", len(alerts))

    #print(alerts)
    normalized_alerts = normalize_alerts_batch(alerts)

    print(normalized_alerts)

    fact_extractor_result = await run_extract_incident_facts()

    print(fact_extractor_result)

    #Print pretty json
    #prett = _json.dumps(normalized_alerts, indent=2)
    #print(prett)



if __name__ == "__main__":
    asyncio.run(main())

