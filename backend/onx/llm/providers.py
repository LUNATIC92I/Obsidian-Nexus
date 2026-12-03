"""Interchangeable LLM providers. The platform never depends on a model: every agent has a deterministic path,
and model output is stored as `model_generated` commentary, never as a verified fact."""
from __future__ import annotations

from dataclasses import dataclass

import httpx

from onx.config import get_settings


@dataclass
class Completion:
    text: str
    tokens: int
    provider: str
    model: str


class LLMError(RuntimeError):
    pass


class BaseProvider:
    name = "none"

    def available(self) -> bool:
        return False

    def complete(self, system: str, prompt: str, max_tokens: int = 800) -> Completion:
        raise LLMError("no LLM provider configured")


class NoneProvider(BaseProvider):
    pass


class OpenAICompatible(BaseProvider):
    """OpenAI, Azure OpenAI (compatible endpoint), vLLM, LM Studio, LocalAI, OpenRouter..."""
    name = "openai_compatible"

    def __init__(self, base_url: str, api_key: str | None, model: str):
        self.base_url, self.api_key, self.model = base_url.rstrip("/"), api_key, model

    def available(self) -> bool:
        return bool(self.base_url and self.model)

    def complete(self, system: str, prompt: str, max_tokens: int = 800) -> Completion:
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        r = httpx.post(f"{self.base_url}/chat/completions", headers=headers, timeout=120, json={
            "model": self.model, "max_tokens": max_tokens, "temperature": 0.2,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}]})
        if r.status_code >= 400:
            raise LLMError(f"LLM HTTP {r.status_code}: {r.text[:300]}")
        d = r.json()
        return Completion(d["choices"][0]["message"]["content"], int((d.get("usage") or {}).get("total_tokens", 0)), self.name, self.model)


class Anthropic(BaseProvider):
    name = "anthropic"

    def __init__(self, api_key: str, model: str, base_url: str | None = None):
        self.api_key, self.model = api_key, model
        self.base_url = (base_url or "https://api.anthropic.com").rstrip("/")

    def available(self) -> bool:
        return bool(self.api_key and self.model)

    def complete(self, system: str, prompt: str, max_tokens: int = 800) -> Completion:
        r = httpx.post(f"{self.base_url}/v1/messages", timeout=120,
                       headers={"x-api-key": self.api_key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
                       json={"model": self.model, "max_tokens": max_tokens, "system": system,
                             "messages": [{"role": "user", "content": prompt}]})
        if r.status_code >= 400:
            raise LLMError(f"LLM HTTP {r.status_code}: {r.text[:300]}")
        d = r.json()
        text = "".join(b.get("text", "") for b in d.get("content", []) if b.get("type") == "text")
        u = d.get("usage") or {}
        return Completion(text, int(u.get("input_tokens", 0)) + int(u.get("output_tokens", 0)), self.name, self.model)


class Ollama(BaseProvider):
    """Local models served by Ollama."""
    name = "ollama"

    def __init__(self, base_url: str, model: str):
        self.base_url, self.model = (base_url or "http://localhost:11434").rstrip("/"), model

    def available(self) -> bool:
        return bool(self.model)

    def complete(self, system: str, prompt: str, max_tokens: int = 800) -> Completion:
        r = httpx.post(f"{self.base_url}/api/chat", timeout=300, json={
            "model": self.model, "stream": False, "options": {"num_predict": max_tokens, "temperature": 0.2},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}]})
        if r.status_code >= 400:
            raise LLMError(f"LLM HTTP {r.status_code}: {r.text[:300]}")
        d = r.json()
        return Completion(d["message"]["content"], int(d.get("eval_count", 0)) + int(d.get("prompt_eval_count", 0)), self.name, self.model)


def get_provider(override: dict | None = None) -> BaseProvider:
    s = get_settings()
    cfg = {"provider": s.llm_provider, "base_url": s.llm_base_url, "api_key": s.llm_api_key, "model": s.llm_model, **(override or {})}
    p = cfg["provider"]
    if p == "openai_compatible":
        return OpenAICompatible(cfg["base_url"] or "https://api.openai.com/v1", cfg["api_key"], cfg["model"] or "")
    if p == "anthropic":
        return Anthropic(cfg["api_key"] or "", cfg["model"] or "claude-sonnet-5-5", cfg["base_url"])
    if p == "ollama":
        return Ollama(cfg["base_url"] or "http://localhost:11434", cfg["model"] or "llama3.1")
    return NoneProvider()


SYSTEM_PROMPT = (
    "You are a security analysis assistant inside OBSIDIAN NEXUS. You receive structured results produced by "
    "deterministic analytics. Summarise them for an analyst. Rules: separate FACTS (directly observed in the data) from "
    "HYPOTHESES (inferences); never claim a vulnerability or compromise is confirmed unless the data says 'confirmed'; "
    "never propose actions outside the authorised scope; be concise and technical."
)
