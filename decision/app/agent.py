"""ARGUS Investigation & Scoring Assistant (Section 4.11) - Groq backend.

A single, bounded agent. Read-only tools only. Capped reasoning steps.
Returns a verdict and suggested S_i/C_i - never issues enforcement
directives directly. Invoked only for novel, unclassified signatures,
with a self-imposed daily call budget as a defensive rate-limit measure."""

import os
import json
import time as _time
import asyncio
from dotenv import load_dotenv
from groq import Groq, BadRequestError, RateLimitError

from app.agent_tools import (
    get_asset_classification, get_recent_related_events,
    check_ip_against_watchlist,
)

load_dotenv()
_client = Groq(api_key=os.environ.get("GROQ_API_KEY"))

MAX_STEPS = 4
MODEL = "openai/gpt-oss-120b"

# Self-imposed daily budget - defensive rate limiting independent of
# whatever the provider's own quota happens to be (see Phase 8 notes:
# Gemini's free tier was exhausted mid-test at 20 req/day).
_DAILY_CALL_LIMIT = 100
_call_log: list[float] = []
_agent_lock = asyncio.Lock()

SYSTEM_PROMPT = """You are the ARGUS Investigation & Scoring Assistant, a bounded \
component of an automated data center containment system. You are being asked to \
assess ONE specific security event that the deterministic scoring engine could not \
confidently classify on its own (it is a novel signature not in the known lookup table).

You have read-only tools. You cannot take any enforcement action. Use the tools \
available to gather context (asset sensitivity, recent related activity, whether the \
source IP is known-bad), then respond with a final JSON verdict, and nothing else, \
in this exact shape:

{"verdict": "Confirmed Attack" | "Suspected False Positive" | "Insufficient Context",
 "suggested_S": <float 1-10>,
 "suggested_C": <float 0-1>,
 "reasoning": "<one or two sentences>"}

Rules:
- If evidence is genuinely ambiguous, use "Insufficient Context" - do not guess.
- "Suspected False Positive" should have suggested_C <= 0.2.
- Keep suggested_S and suggested_C consistent with your reasoning.
- Respond with ONLY the JSON object as your final message, no other text, no markdown fences.
"""

# OpenAI-compatible tool schema (Groq's chat completions API format).
_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "get_asset_classification",
            "description": "Look up the sensitivity tier, role, and weight of an asset.",
            "parameters": {
                "type": "object",
                "properties": {"asset_id": {"type": "string"}},
                "required": ["asset_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_recent_related_events",
            "description": "List recent events logged against this asset in a trailing window.",
            "parameters": {
                "type": "object",
                "properties": {
                    "asset_id": {"type": "string"},
                    "window_seconds": {"type": "integer"},
                },
                "required": ["asset_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_ip_against_watchlist",
            "description": "Check a source IP against a small local watchlist of known-bad addresses.",
            "parameters": {
                "type": "object",
                "properties": {"ip": {"type": "string"}},
                "required": ["ip"],
            },
        },
    },
]


def _budget_available() -> bool:
    now = _time.time()
    _call_log[:] = [t for t in _call_log if now - t < 86400]
    return len(_call_log) < _DAILY_CALL_LIMIT


def _run_tool(name: str, tool_input: dict, engine) -> dict:
    if name == "get_asset_classification":
        return get_asset_classification(tool_input["asset_id"])
    if name == "get_recent_related_events":
        return get_recent_related_events(engine, tool_input["asset_id"],
                                          tool_input.get("window_seconds", 60))
    if name == "check_ip_against_watchlist":
        return check_ip_against_watchlist(tool_input["ip"])
    return {"error": f"unknown tool {name}"}


def _parse_verdict_text(text: str) -> dict:
    text = text.strip()
    if text.startswith("```"):
        text = text.split("```")[1]
        text = text.removeprefix("json").strip()
    return json.loads(text)


def _create_with_retry(messages, attempts=3):
    """Retry transient provider rejections. gpt-oss intermittently emits
    tool calls whose names are not in the schema (e.g. 'JSON', or a mangled
    'check_ip_against_watchlist<|channel|>commentary'); the API rejects those
    server-side as tool_use_failed before we see them. TPM rate limits (429)
    are also transient. A bounded retry almost always lands a clean verdict;
    only genuine failures are re-raised for the generic handler to absorb."""
    for attempt in range(1, attempts + 1):
        try:
            return _client.chat.completions.create(
                model=MODEL,
                messages=messages,
                tools=_TOOLS,
                max_tokens=1024,
            )
        except BadRequestError as e:
            if "tool_use_failed" in str(e) or "request.tools" in str(e):
                print(f"[agent] provider rejected spurious tool call "
                      f"(attempt {attempt}/{attempts}) - retrying")
                _time.sleep(1.0 * attempt)
            else:
                raise
        except RateLimitError:
            print(f"[agent] provider rate limit hit (attempt {attempt}/{attempts}) - retrying")
            _time.sleep(2.0 * attempt)
    raise RuntimeError("Groq rejected generation after all retries")


def investigate(engine, asset_id: str, signature: str, domain: str, src_ip: str | None) -> dict:
    """Runs the bounded ReAct loop against Groq. Returns a verdict dict.
    Fails safe to Insufficient Context on any error or budget exhaustion
    (never raises to the caller)."""

    if not _budget_available():
        print(f"[agent] daily call budget reached ({_DAILY_CALL_LIMIT}/24h) - skipping investigation for {signature}")
        return {"verdict": "Insufficient Context", "suggested_S": 3.0, "suggested_C": 0.3,
                "reasoning": "Agent daily call budget exhausted; deferring to deterministic scoring only."}

    user_prompt = (
        f"New, unrecognized event:\n"
        f"- asset_id: {asset_id}\n"
        f"- signature: {signature}\n"
        f"- domain: {domain}\n"
        f"- source_ip: {src_ip or 'unknown'}\n\n"
        f"Investigate and return your verdict."
    )

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]

    try:
        for _ in range(MAX_STEPS):
            _call_log.append(_time.time())
            response = _create_with_retry(messages)
            message = response.choices[0].message
            messages.append(message.model_dump(exclude_none=True))

            if not message.tool_calls:
                verdict = _parse_verdict_text(message.content or "")
                print(f"[agent] verdict for {asset_id}/{signature}: {verdict}")
                return verdict

            # Groq's gpt-oss models occasionally emit a spurious "json" tool
            # call wrapping the real answer instead of returning plain text.
            # Recover the verdict from it directly rather than treating it
            # as an error.
            json_calls = [c for c in message.tool_calls if c.function.name == "json"]
            if json_calls:
                verdict = json.loads(json_calls[0].function.arguments)
                print(f"[agent] verdict for {asset_id}/{signature} (via json-tool workaround): {verdict}")
                return verdict

            for call in message.tool_calls:
                args = json.loads(call.function.arguments)
                result = _run_tool(call.function.name, args, engine)
                messages.append({
                    "role": "tool",
                    "tool_call_id": call.id,
                    "content": json.dumps(result),
                })

        print(f"[agent] step cap reached for {asset_id}/{signature} - defaulting to Insufficient Context")
    except Exception as e:
        print(f"[agent] ERROR investigating {asset_id}/{signature}: {type(e).__name__}: {e}")

    return {"verdict": "Insufficient Context", "suggested_S": 3.0, "suggested_C": 0.3,
            "reasoning": "Agent could not reach a confident conclusion (step cap or error)."}
