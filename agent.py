"""
agent.py — Core agent loop for the Detection Engineering Copilot.

Talks to RockAI (OpenAI-compatible proxy) with function calling, dispatches
tool calls to the Splunk client and detection store, and loops until the
model produces a final natural-language answer.

This module is UI-agnostic: app.py (Streamlit) and a CLI can both use it.
"""

import json
import os
import time
from pathlib import Path
from typing import Callable, Generator

from openai import OpenAI

from tools.schemas import TOOL_SCHEMAS
from tools.splunk_client import SplunkClient
from tools.detection_store import DetectionStore

# ---------------------------------------------------------------------------
# Configuration — adjust to your RockAI endpoint details
# ---------------------------------------------------------------------------
ROCKAI_BASE_URL = os.environ.get("ROCKAI_BASE_URL", "https://rockai.blackrock.internal/v1")
ROCKAI_API_KEY = os.environ.get("ROCKAI_API_KEY", "")
ROCKAI_MODEL = os.environ.get("ROCKAI_MODEL", "gpt-4o")

MAX_TOOL_ROUNDS = 12          # hard stop so a confused model can't loop forever
TOOL_RESULT_CHAR_LIMIT = 30_000  # truncate giant Splunk result payloads

PROJECT_ROOT = Path(__file__).parent
SYSTEM_PROMPT_PATH = PROJECT_ROOT / "config" / "system_prompt.md"
ENVIRONMENT_PATH = PROJECT_ROOT / "config" / "environment.yaml"


def load_system_prompt() -> str:
    """System prompt = adaptation rules + the environment manifest inlined,
    so the model always knows your indexes/macros/datamodels without a tool call."""
    prompt = SYSTEM_PROMPT_PATH.read_text()
    env = ENVIRONMENT_PATH.read_text()
    return prompt.replace("{{ENVIRONMENT_MANIFEST}}", env)


class Agent:
    def __init__(self):
        self.client = OpenAI(base_url=ROCKAI_BASE_URL, api_key=ROCKAI_API_KEY)
        self.splunk = SplunkClient()
        self.store = DetectionStore()
        # name -> callable; signatures match the JSON schemas in tools/schemas.py
        self.dispatch_table: dict[str, Callable] = {
            "search_detections": self.store.search_detections,
            "get_detection": self.store.get_detection,
            "list_detections_for_technique": self.store.list_detections_for_technique,
            "run_search": self.splunk.run_search,
            "get_job_performance": self.splunk.get_job_performance,
            "list_indexes": self.splunk.list_indexes,
            "get_sourcetypes": self.splunk.get_sourcetypes,
            "check_datamodel": self.splunk.check_datamodel,
            "expand_macro": self.splunk.expand_macro,
        }

    # ------------------------------------------------------------------
    def _dispatch(self, name: str, raw_args: str) -> str:
        """Route one tool call. Always returns a JSON string; errors are
        returned to the model so it can self-correct instead of crashing."""
        try:
            args = json.loads(raw_args or "{}")
        except json.JSONDecodeError as e:
            return json.dumps({"error": f"Invalid JSON arguments: {e}"})

        fn = self.dispatch_table.get(name)
        if fn is None:
            return json.dumps({"error": f"Unknown tool: {name}"})

        try:
            result = fn(**args)
        except TypeError as e:
            return json.dumps({"error": f"Bad arguments for {name}: {e}"})
        except Exception as e:  # surface Splunk/DB errors to the model
            return json.dumps({"error": f"{type(e).__name__}: {e}"})

        payload = json.dumps(result, default=str)
        if len(payload) > TOOL_RESULT_CHAR_LIMIT:
            payload = payload[:TOOL_RESULT_CHAR_LIMIT] + '... [TRUNCATED — narrow the search or lower max_results]"}'
        return payload

    # ------------------------------------------------------------------
    def run(self, messages: list[dict]) -> Generator[dict, None, None]:
        """Agent loop. Yields events the UI can render live:
          {"type": "tool_call", "name": ..., "args": ...}
          {"type": "tool_result", "name": ..., "preview": ...}
          {"type": "final", "content": ...}
        `messages` should NOT include the system prompt; it's added here.
        """
        convo = [{"role": "system", "content": load_system_prompt()}] + messages

        for _ in range(MAX_TOOL_ROUNDS):
            resp = self.client.chat.completions.create(
                model=ROCKAI_MODEL,
                messages=convo,
                tools=TOOL_SCHEMAS,
                temperature=0.1,  # SPL rewriting wants determinism, not creativity
            )
            msg = resp.choices[0].message

            if not msg.tool_calls:
                yield {"type": "final", "content": msg.content or ""}
                return

            # Append assistant message with tool calls, then execute each
            convo.append({
                "role": "assistant",
                "content": msg.content,
                "tool_calls": [
                    {"id": tc.id, "type": "function",
                     "function": {"name": tc.function.name, "arguments": tc.function.arguments}}
                    for tc in msg.tool_calls
                ],
            })

            for tc in msg.tool_calls:
                yield {"type": "tool_call", "name": tc.function.name,
                       "args": tc.function.arguments}
                t0 = time.time()
                result = self._dispatch(tc.function.name, tc.function.arguments)
                yield {"type": "tool_result", "name": tc.function.name,
                       "elapsed": round(time.time() - t0, 2),
                       "preview": result[:500]}
                convo.append({"role": "tool", "tool_call_id": tc.id, "content": result})

        yield {"type": "final",
               "content": "I hit the maximum number of tool rounds for one question. "
                          "Here's where I got to — ask a follow-up to continue."}
