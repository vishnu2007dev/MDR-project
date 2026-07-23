"""
llm/llm_client.py — The ONLY module that calls Ollama directly.

All agents must call LLMClient.chat_json() — never hit the Ollama API from
agent files directly. This single-entry-point design means:
  - One place to change the model name or API URL
  - One place to add authentication if we move off Ollama to a cloud LLM
  - One place to add rate limiting or caching later
  - One place to monitor LLM latency and error rates

How Ollama's /api/chat works:
  - POST to http://localhost:11434/api/chat
  - Request body: {"model": "qwen3:8b", "messages": [...], "stream": false}
  - The messages array follows OpenAI's format:
      [{"role": "system", "content": "..."}, {"role": "user", "content": "..."}]
  - Response: {"message": {"content": "<model output>"}, ...}

Why requests instead of the ollama Python library?
  - requests is already in requirements.txt (used by many other modules)
  - Direct HTTP gives us full control over timeouts and error handling
  - The ollama SDK is an additional dependency that adds no capability here

Security risks handled:
  1. LLM output may contain code fences  → _strip_fences() removes them
  2. LLM output may be malformed JSON    → json.loads() with try/except
  3. LLM may hallucinate technique IDs  → validate_technique() checks allowlist
  4. Primary model may be down          → automatic fallback to secondary model
  5. Ollama may time out                → timeout=120s prevents indefinite hang
"""

from __future__ import annotations

import json
import re
from typing import Any

import requests
from loguru import logger

from shared.config import settings
from llm.prompts import VALID_TECHNIQUES


class LLMClient:
    """
    Thin wrapper around the Ollama /api/chat endpoint.

    Usage:
        client = LLMClient()
        result = client.chat_json(
            system_prompt=ENDPOINT_SYSTEM_PROMPT,
            user_message=build_alert_prompt(alerts)
        )
        # result is a dict ready for AgentFinding(**result)

    Thread-safety:
        Each call creates a new HTTP request — this class holds no mutable
        state and is safe to use from multiple threads simultaneously.
    """

    # Ollama's /api/chat endpoint path
    _CHAT_PATH = "/api/chat"

    # Maximum seconds to wait for a complete model response.
    # qwen3:8b on 32GB RAM can take 60–180s for a structured JSON response
    # when other Docker services are also consuming RAM.
    # 300s gives a 5-minute window which covers worst-case load scenarios.
    _TIMEOUT_SECONDS = 300

    def __init__(self) -> None:
        """
        Initialise with the base URL and model names from settings.

        No network calls are made here — connection happens on first chat_json()
        call. This means the client can be instantiated at module import time
        without requiring Ollama to be running.
        """
        self._base_url = settings.ollama_url.rstrip("/")
        self._primary_model = settings.ollama_model
        self._fallback_model = settings.ollama_fallback

        logger.debug(
            f"LLMClient ready — primary={self._primary_model}, "
            f"fallback={self._fallback_model}, url={self._base_url}"
        )

    def chat_json(
        self,
        system_prompt: str,
        user_message: str,
        context: str = "",
    ) -> dict[str, Any]:
        """
        Call the LLM and return the response as a parsed dict.

        Attempts the primary model first. If it fails (network error, bad JSON,
        or timeout), logs the error and retries once with the fallback model.
        If both fail, raises RuntimeError.

        Args:
            system_prompt: The agent's identity and output format instructions.
            user_message:  The actual task (alerts, IOCs, etc.).
            context:       Optional additional context injected between system
                           and user messages (e.g. similar past cases from FAISS).

        Returns:
            Parsed dict from the model's JSON response.

        Raises:
            RuntimeError: If both primary and fallback models fail.
        """
        # Retry chain: primary twice (JSON quirks), then fallback if different.
        # Never load a second large model on CPU during a hunt — that doubles RAM
        # pressure and can push a 3-minute hunt into 10+ minutes.
        models: list[str] = [self._primary_model, self._primary_model]
        if self._fallback_model and self._fallback_model != self._primary_model:
            models.append(self._fallback_model)

        last_exc: Exception | None = None
        for attempt, model in enumerate(models, start=1):
            try:
                # Second primary attempt: shorten context so JSON is likelier to finish
                ctx = "" if attempt == 2 and model == self._primary_model else context
                result = self._call_model(model, system_prompt, user_message, ctx)
                if attempt > 1:
                    logger.warning(
                        f"LLM succeeded on attempt {attempt}/{len(models)} "
                        f"(model={model})"
                    )
                return result

            except (requests.RequestException, json.JSONDecodeError, ValueError) as exc:
                last_exc = exc
                logger.error(
                    f"LLM attempt {attempt}/{len(models)} failed "
                    f"(model={model}): {type(exc).__name__}: {exc}"
                )

        raise RuntimeError(
            f"LLM failed after {len(models)} attempts "
            f"(primary={self._primary_model}, fallback={self._fallback_model}). "
            f"Is Ollama running at {self._base_url}?"
        ) from last_exc

    def _call_model(
        self,
        model: str,
        system_prompt: str,
        user_message: str,
        context: str,
    ) -> dict[str, Any]:
        """
        Make a single HTTP call to Ollama and parse the JSON response.

        Args:
            model:         The model name (e.g. 'qwen3:8b').
            system_prompt: System message.
            user_message:  User message.
            context:       Optional context message (injected as second system msg).

        Returns:
            Parsed dict from the model's text output.

        Raises:
            requests.RequestException: If the HTTP call fails.
            json.JSONDecodeError:      If the model returned non-JSON.
            ValueError:                If required JSON keys are missing.
        """
        messages = self._build_messages(system_prompt, user_message, context)

        payload = {
            "model": model,
            "messages": messages,
            "stream": False,
            # format="json": Ollama-level JSON mode — constrains the model's
            # token sampler to only emit valid JSON. This is the most reliable
            # way to get consistent JSON output regardless of model quirks.
            # Eliminates JSONDecodeError and invalid-escape failures entirely.
            "format": "json",
            "options": {
                # temperature=0: fully deterministic output
                "temperature": 0,
                # num_predict: AgentFinding JSON is ~200-250 tokens.
                # 400 gives headroom without letting the model ramble.
                # Fallback model (qwen3:8b) needs the same limit to avoid
                # returning an empty response on a cold load.
                "num_predict": 400,
                # stop token: halt as soon as the JSON object closes
                "stop": ["\n\n\n"],
            },
            # keep_alive=-1: keep model in RAM permanently between agent calls.
            # Without this, Ollama unloads after 5 min → 20-30s reload penalty
            # per agent call (4 agents = up to 2 extra minutes).
            "keep_alive": -1,
        }

        url = f"{self._base_url}{self._CHAT_PATH}"

        logger.debug(f"Calling Ollama model={model} at {url}")

        # Explicit timeout prevents indefinite hang if Ollama is stuck on a
        # long context or the model is being pulled/swapped
        response = requests.post(url, json=payload, timeout=self._TIMEOUT_SECONDS)

        # Raise for any 4xx or 5xx HTTP status (model not found, server error)
        response.raise_for_status()

        data = response.json()
        raw_text: str = data.get("message", {}).get("content", "")

        if not raw_text.strip():
            raise ValueError(f"Ollama returned empty response for model '{model}'")

        logger.debug(f"Ollama raw response ({len(raw_text)} chars): {raw_text[:200]}...")

        return self._parse_json_response(raw_text)

    def _build_messages(
        self,
        system_prompt: str,
        user_message: str,
        context: str,
    ) -> list[dict[str, str]]:
        """
        Build the messages array in OpenAI chat format.

        Args:
            system_prompt: Agent identity and rules.
            user_message:  The task (alerts or IOCs).
            context:       Optional retrieved memories from vector store.

        Returns:
            List of {"role": ..., "content": ...} dicts.
        """
        messages: list[dict[str, str]] = [
            {"role": "system", "content": system_prompt},
        ]

        # If we have relevant past context from the vector store, inject it
        # as a second system message so the model can reference past cases
        if context:
            # Cap enrichment / memory context — long dumps cause phi3 to
            # truncate JSON mid-object (missing commas / unclosed braces).
            clean_context = context[:800]
            messages.append({
                "role": "system",
                "content": f"ENRICHMENT / MEMORY CONTEXT:\n{clean_context}",
            })

        messages.append({"role": "user", "content": user_message})
        return messages

    def _parse_json_response(self, raw_text: str) -> dict[str, Any]:
        """
        Extract valid JSON from raw LLM output.

        LLMs frequently wrap JSON in markdown code fences:
            ```json
            {"key": "value"}
            ```
        This method strips fences and extracts the first valid JSON object.

        Args:
            raw_text: Raw text output from the LLM.

        Returns:
            Parsed dict.

        Raises:
            json.JSONDecodeError: If no valid JSON object is found.
        """
        # Step 1: strip code fences — matches ```json ... ``` or ``` ... ```
        cleaned = _strip_fences(raw_text)

        # Step 2: find the first {...} block in case the model added preamble text
        # e.g. "Here is my analysis: {...}"
        match = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if not match:
            raise json.JSONDecodeError(
                "No JSON object found in model output",
                cleaned,
                0,
            )

        json_str = match.group(0)

        # Stage 1: targeted repair — remove backslash from known-invalid sequences.
        # phi3 emits \e, \s, \p, \c etc. inside string values.
        # Valid JSON escapes are: \" \\ \/ \b \f \n \r \t \uXXXX
        # Everything else is illegal and must be fixed before json.loads.
        json_str = re.sub(r'\\([^"\\/bfnrtu0-9])', r'\1', json_str)

        try:
            parsed: dict[str, Any] = json.loads(json_str)
        except json.JSONDecodeError:
            # Stage 2: aggressive fallback — strip ALL lone backslashes that are
            # not part of a valid two-character escape sequence.
            # Handles edge cases the targeted regex misses (e.g. \xNN, \\e).
            json_str = re.sub(r'\\(?!["\\/bfnrtu])', '', json_str)
            parsed = json.loads(json_str)  # let this raise if still broken

        # Step 3: validate the MITRE technique ID if present
        if "mitre_technique" in parsed:
            parsed["mitre_technique"] = self.validate_technique(
                parsed["mitre_technique"]
            )

        return parsed

    @staticmethod
    def validate_technique(technique_id: str) -> str:
        """
        Check the technique ID against the MITRE ATT&CK allowlist.

        Handles three LLM output formats:
          - "T1003.001"           → standard (best case)
          - "['T1071.001', ...]"  → phi3 sometimes returns a Python-style list
          - "T1003: Description"  → model appended a description after the ID

        Returns:
            The first valid technique ID found, or 'T0000' if none match.
        """
        raw = str(technique_id).strip()

        # Handle array/list notation: pick each candidate and return first valid
        # e.g. "['T1071.001', 'T1021.002']"
        if raw.startswith("["):
            candidates = re.findall(r"T\d{4}(?:\.\d{3})?", raw, re.IGNORECASE)
        else:
            # Handle "T1003: Description" — take only the ID part before any space/colon
            candidates = re.findall(r"T\d{4}(?:\.\d{3})?", raw, re.IGNORECASE)

        for candidate in candidates:
            cleaned = candidate.upper()
            if cleaned in VALID_TECHNIQUES:
                return cleaned

        if candidates:
            logger.warning(
                f"Model returned unrecognised MITRE technique '{technique_id}' "
                f"(candidates={candidates}) → replacing with T0000"
            )
        else:
            logger.warning(
                f"Model returned unknown MITRE technique '{technique_id}' → "
                f"replacing with T0000"
            )
        return "T0000"

    def is_available(self) -> bool:
        """
        Quick connectivity check — returns True if Ollama is reachable.

        Does NOT check if the specific model is loaded, only that the
        Ollama server process is running and accepting connections.

        Used by: coordinator.py startup health check.
        """
        try:
            response = requests.get(
                f"{self._base_url}/api/tags",
                timeout=5,
            )
            return response.status_code == 200
        except requests.RequestException:
            return False


# ── Module-level helpers ───────────────────────────────────────────────────────

def _strip_fences(text: str) -> str:
    """
    Remove markdown code fences from LLM output.

    Handles all of these patterns:
        ```json\\n{...}\\n```
        ```\\n{...}\\n```
        `{...}`

    Args:
        text: Raw LLM output text.

    Returns:
        Text with all code fence markers removed.
    """
    # Remove triple-backtick fences with optional language specifier
    text = re.sub(r"```(?:json|python|yaml|text)?\s*", "", text)
    text = re.sub(r"```", "", text)
    # Remove single backtick wrapping
    text = re.sub(r"`([^`]+)`", r"\1", text)
    return text.strip()


# ── Module-level singleton ─────────────────────────────────────────────────────
# Agents import this directly:
#   from llm.llm_client import llm_client
#
# Creating it once at module import time means all agents share the same
# client instance (saves re-reading settings on every call).
llm_client = LLMClient()
