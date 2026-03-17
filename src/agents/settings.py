"""
LLM client and per-agent ModelSettings constants.

Centralises all tuning knobs so that individual agent modules can simply
import the pre-configured objects they need.

The LLM endpoint is read from the ``LLM_BASE_URL`` environment variable
(default: ``http://192.168.8.166:1234/v1``).
"""

import os

from dotenv import load_dotenv
from openai import AsyncOpenAI
from agents import ModelSettings, OpenAIChatCompletionsModel

load_dotenv()

# ---------------------------------------------------------------------------
# LLM client
# ---------------------------------------------------------------------------

client = AsyncOpenAI(
    base_url=os.environ.get("LLM_BASE_URL", "http://192.168.8.166:1234/v1"),
    api_key=os.environ.get("LLM_API_KEY", "dummy-key"),
)

model = OpenAIChatCompletionsModel(
    "unsloth/qwen3.5-35b-a3b",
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
    temperature=0.7,
    top_p=0.95,
    verbosity="low",
    presence_penalty=0.2,
    max_tokens=32768,
    extra_body={
        "top_k": 20,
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
