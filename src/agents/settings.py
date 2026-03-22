"""
LLM client and per-agent ModelSettings constants.

Centralises all tuning knobs so that individual agent modules can simply
import the pre-configured objects they need.

The LLM endpoint is read from the ``LLM_BASE_URL`` environment variable
(default: ``http://192.168.8.166:1234/v1``).
"""

import os

import httpx
from agents import ModelSettings, OpenAIChatCompletionsModel, OpenAIResponsesModel
from dotenv import load_dotenv
from openai import AsyncOpenAI

load_dotenv()

# ---------------------------------------------------------------------------
# LLM client
# ---------------------------------------------------------------------------


client = AsyncOpenAI(
    timeout=httpx.Timeout(
        connect=30.0,
        read=3600.0,
        write=60.0,
        pool=60.0,
    ),
    max_retries=0,
    base_url=os.environ.get("LLM_BASE_URL", "http://100.103.228.51:1234/v1"),
    api_key=os.environ.get("LLM_API_KEY", "dummy-key"),
)


model = OpenAIResponsesModel(
    "minimax-m2.5@q8_0",
    openai_client=client,
)

# ---------------------------------------------------------------------------
# Per-role ModelSettings
# ---------------------------------------------------------------------------

THINKING_GENERAL_TASKS_MODEL_SETTINGS = ModelSettings(
    temperature=1.0,
    top_p=0.95,
    presence_penalty=1.5,
    max_tokens=32768,
    extra_body={
        "top_k": 20,
        "min_p": 0.0,
        "repetition_penalty": 1.0,
    },
)

PLANNER_MODEL_SETTINGS = ModelSettings(
    temperature=0.6,
    top_p=0.95,
    verbosity="low",
    presence_penalty=0.0,
    max_tokens=32768,
    extra_body={
        "top_k": 20,
        "min_p": 0.0,
        "repetition_penalty": 1.0,
    },
)

CASE_BUILDER_MODEL_SETTINGS = ModelSettings(
    temperature=0.5,
    top_p=0.95,
    verbosity="low",
    presence_penalty=0.0,
    max_tokens=16384,
    extra_body={
        "top_k": 20,
        "min_p": 0.0,
        "repetition_penalty": 1.0,
        'enable_thinking': True
    },
)

CASE_BUILDER_MODEL_MINIMAX_SETTINGS = ModelSettings(
    temperature=0.3,
    top_p=0.95,
    verbosity="low",
    presence_penalty=0.0,
    max_tokens=16384,
    extra_body={
        "top_k": 40,
        "min_p": 0.0,
        "repetition_penalty": 1.0,
    },
)


FACT_EXTRACTOR_MODEL_SETTINGS = ModelSettings(
    temperature=0.3,
    top_p=0.95,
    presence_penalty=0.0,
    max_tokens=32768,
    extra_body={
        "top_k": 20,
        "min_p": 0.0,
        "repetition_penalty": 1.0,
        'enable_thinking': True,
        "reasoning_effort": "high"
    },
)

FACT_EXTRACTOR_MODEL_MINIMAX_SETTINGS = ModelSettings(
    temperature=1,
    top_p=0.95,
    verbosity="low",
    presence_penalty=0.0,
    max_tokens=16384,
    extra_body={
        "top_k": 40,
        "min_p": 0.0,
        "repetition_penalty": 1.0,
    },
)

INVESTIGATOR_MODEL_SETTINGS = ModelSettings(
    temperature=0.6,
    top_p=0.95,
    presence_penalty=0.0,
    max_tokens=32768,
    extra_body={
        "top_k": 20,
        "min_p": 0.0,
        "repetition_penalty": 1.0,
    },
)

REPORTER_MODEL_SETTINGS = ModelSettings(
    temperature=0.3,
    top_p=0.95,
    presence_penalty=0.0,
    max_tokens=32768,
    verbosity="low",
    extra_body={
        "top_k": 20,
        "min_p": 0.0,
        "repetition_penalty": 1.0,
    },
)
