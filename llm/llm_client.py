# sruthi and vishnu
from __future__ import annotations
import json
import re
from typing import Any
import requests
from loguru import logger
from shared.config import settings
from llm.prompts import VALID_TECHNIQUES
class LLMClient:
    _CHAT_PATH = "/api/chat"
    _TIMEOUT_SECONDS = 300
    def __init__(self) -> None:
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
        for attempt, model in enumerate([self._primary_model, self._fallback_model], start=1):
            try:
                result = self._call_model(model, system_prompt, user_message, context)
                if attempt == 2:
                    logger.warning(
                        f"Primary model '{self._primary_model}' failed — "
                        f"used fallback '{self._fallback_model}' successfully"
                    )
                return result
            except (requests.RequestException, json.JSONDecodeError, ValueError) as exc:
                logger.error(
                    f"LLM attempt {attempt}/2 failed "
                    f"(model={model}): {type(exc).__name__}: {exc}"
                )
                if attempt == 2:
                    raise RuntimeError(
                        f"Both primary model '{self._primary_model}' and "
                        f"fallback '{self._fallback_model}' failed. "
                        f"Is Ollama running at {self._base_url}?"
                    ) from exc
        raise RuntimeError("LLM call failed unexpectedly")
    def _call_model(
        self,
        model: str,
        system_prompt: str,
        user_message: str,
        context: str,
    ) -> dict[str, Any]:
        messages = self._build_messages(system_prompt, user_message, context)
        payload = {
            "model": model,
            "messages": messages,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": 0,
                "num_predict": 500,
            },
            "keep_alive": -1,
        }
        url = f"{self._base_url}{self._CHAT_PATH}"
        logger.debug(f"Calling Ollama model={model} at {url}")
        response = requests.post(url, json=payload, timeout=self._TIMEOUT_SECONDS)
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
        messages: list[dict[str, str]] = [
            {"role": "system", "content": system_prompt},
        ]
        if context:
            messages.append({
                "role": "system",
                "content": f"RELEVANT PAST CASES FROM MEMORY:\n{clean_context}",
            })
        messages.append({"role": "user", "content": user_message})
        return messages
    def _parse_json_response(self, raw_text: str) -> dict[str, Any]:
        cleaned = _strip_fences(raw_text)
        match = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if not match:
            raise json.JSONDecodeError(
                "No JSON object found in model output",
                cleaned,
                0,
            )
        json_str = match.group(0)
        json_str = re.sub(r'\\([^"\\/bfnrtu0-9])', r'\1', json_str)
        parsed: dict[str, Any] = json.loads(json_str)
        if "mitre_technique" in parsed:
            parsed["mitre_technique"] = self.validate_technique(
                parsed["mitre_technique"]
            )
        return parsed
    @staticmethod
    def validate_technique(technique_id: str) -> str:
        raw = str(technique_id).strip()
        if raw.startswith("["):
            candidates = re.findall(r"T\d{4}(?:\.\d{3})?", raw, re.IGNORECASE)
        else:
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
        try:
            response = requests.get(
                f"{self._base_url}/api/tags",
                timeout=5,
            )
            return response.status_code == 200
        except requests.RequestException:
            return False
def _strip_fences(text: str) -> str:
    text = re.sub(r"```(?:json|python|yaml|text)?\s*", "", text)
    text = re.sub(r"```", "", text)
    text = re.sub(r"`([^`]+)`", r"\1", text)
    return text.strip()
llm_client = LLMClient()
