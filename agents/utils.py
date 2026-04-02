"""
Shared utilities for agent JSON parsing with retry logic.
Local LLMs sometimes wrap JSON in prose or partial fences — this handles it.
"""
import json
import re
import time
from typing import Any


def _repair_truncated_json(raw: str) -> str:
    """
    Attempt to close a truncated JSON object by balancing braces/brackets
    and appending any missing closing characters.
    """
    # Find where the JSON object starts
    start = raw.find("{")
    if start == -1:
        return raw
    raw = raw[start:]

    # Walk through and track open braces/brackets
    stack = []
    in_string = False
    escape_next = False

    for ch in raw:
        if escape_next:
            escape_next = False
            continue
        if ch == "\\" and in_string:
            escape_next = True
            continue
        if ch == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        if ch == "{":
            stack.append("}")
        elif ch == "[":
            stack.append("]")
        elif ch in ("]", "}"):
            if stack and stack[-1] == ch:
                stack.pop()

    # Close any open string first
    if in_string:
        raw += '"'

    # Append missing closing chars in reverse order
    raw += "".join(reversed(stack))
    return raw


def extract_json(raw: str) -> Any:
    """
    Robustly extract a JSON object from LLM output.
    Handles: plain JSON, ```json fences, JSON embedded in prose, truncated output.
    Raises ValueError if no valid JSON found after all repair attempts.
    """
    raw = raw.strip()

    # 1. Strip markdown fences
    if "```" in raw:
        match = re.search(r"```(?:json)?\s*([\s\S]*?)```", raw)
        if match:
            raw = match.group(1).strip()

    # 2. Try direct parse
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        pass

    # 3. Find the outermost {...} block and try parsing that
    start = raw.find("{")
    end = raw.rfind("}")
    if start != -1 and end != -1 and end > start:
        try:
            return json.loads(raw[start : end + 1])
        except json.JSONDecodeError:
            pass

    # 4. Truncated output — attempt structural repair
    if start != -1:
        repaired = _repair_truncated_json(raw)
        try:
            return json.loads(repaired)
        except json.JSONDecodeError:
            pass

    raise ValueError(f"Could not extract valid JSON from LLM output. Raw (first 300 chars):\n{raw[:300]}")


def call_with_retry(client, model: str, messages: list, max_tokens: int, retries: int = 2, json_mode: bool = False) -> str:
    """
    Call Ollama chat completions with automatic retry on failure.
    json_mode=True sets response_format to force valid JSON output (Ollama supports this).
    Returns the raw text content string.
    """
    last_err = None
    kwargs: dict = {"model": model, "messages": messages, "max_tokens": max_tokens}
    if json_mode:
        kwargs["response_format"] = {"type": "json_object"}

    for attempt in range(retries + 1):
        try:
            response = client.chat.completions.create(**kwargs)
            return response.choices[0].message.content
        except Exception as e:
            last_err = e
            if attempt < retries:
                time.sleep(2 ** attempt)
    raise RuntimeError(f"Ollama call failed after {retries + 1} attempts: {last_err}")
