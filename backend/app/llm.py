"""LLM provider interface for Ghost.

One interface, `LLMProvider`, with two implementations behind the
GHOST_LLM_PROVIDER setting:

- "ollama" (default): local Qwen 7B via Ollama, used for the demo.
- "cloud": free-tier cloud API stub. It is a config swap only: set
  GHOST_CLOUD_API_URL + GHOST_CLOUD_API_KEY (+ optional GHOST_CLOUD_MODEL)
  and every triage/fix prompt goes to the cloud provider instead. With no
  key configured it fails with a plain-language error instead of crashing.

All triage and fix prompts go through this interface only.
"""
from __future__ import annotations

import json
import urllib.request
import urllib.error

from . import config


class LLMError(Exception):
    """Raised when the LLM cannot be reached or returns nothing usable."""


class LLMProvider:
    """Interface every provider implements."""

    name: str = "base"

    def generate(self, prompt: str) -> str:
        raise NotImplementedError


class OllamaProvider(LLMProvider):
    """Local Qwen 7B through Ollama. No keys, no paid calls, works offline."""

    name = "ollama"

    def __init__(self, base_url: str = config.OLLAMA_URL,
                 model: str = config.OLLAMA_MODEL,
                 timeout_s: int = config.OLLAMA_TIMEOUT_S):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_s = timeout_s

    def generate(self, prompt: str) -> str:
        url = f"{self.base_url}/api/generate"
        payload = json.dumps({
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.2},
        }).encode("utf-8")
        req = urllib.request.Request(
            url, data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            # 404 almost always means the model is not pulled yet.
            if exc.code == 404:
                raise LLMError(
                    f"Ollama answered but the model {self.model} is not "
                    "pulled yet. Run this first: "
                    f"ollama pull {self.model}"
                ) from exc
            raise LLMError(
                f"Ollama answered with HTTP {exc.code}. "
                f"{exc.read().decode('utf-8', 'replace')[:200]}"
            ) from exc
        except urllib.error.URLError as exc:
            raise LLMError(
                "Ollama is not running or not reachable at "
                f"{self.base_url}. Start Ollama and pull the model "
                f"({self.model}) before scanning. "
                f"Underlying error: {exc.reason}"
            ) from exc
        except TimeoutError as exc:
            raise LLMError(
                f"Ollama took longer than {self.timeout_s}s to answer. "
                "The model may still be loading; try the scan again."
            ) from exc
        text = (data.get("response") or "").strip()
        if not text:
            raise LLMError(
                "Ollama answered but returned an empty reply. "
                "The model may not be loaded; try the scan again."
            )
        return text


class CloudProvider(LLMProvider):
    """Free-tier cloud API stub.

    Config swap only: point GHOST_CLOUD_API_URL at an OpenAI-compatible
    chat-completions endpoint (Gemini or Groq free tier) and set
    GHOST_CLOUD_API_KEY. No key is needed for the demo; with none
    configured this raises a plain-language error instead of failing
    silently. The same prompt text is sent, so triage and fix output
    stay identical across providers.
    """

    name = "cloud"

    def __init__(self, api_url: str = config.CLOUD_API_URL,
                 api_key: str = config.CLOUD_API_KEY,
                 model: str = config.CLOUD_MODEL,
                 timeout_s: int = config.OLLAMA_TIMEOUT_S):
        self.api_url = api_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout_s = timeout_s

    def generate(self, prompt: str) -> str:
        if not self.api_url or not self.api_key:
            raise LLMError(
                "Cloud LLM provider is selected but not configured. "
                "Set GHOST_CLOUD_API_URL and GHOST_CLOUD_API_KEY "
                "(Gemini or Groq free tier) or switch back to the local "
                "Ollama provider with GHOST_LLM_PROVIDER=ollama."
            )
        url = f"{self.api_url}/chat/completions"
        payload = json.dumps({
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.2,
        }).encode("utf-8")
        req = urllib.request.Request(
            url, data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            raise LLMError(
                f"Cloud LLM at {self.api_url} is not reachable: {exc.reason}"
            ) from exc
        try:
            text = data["choices"][0]["message"]["content"].strip()
        except (KeyError, IndexError, AttributeError) as exc:
            raise LLMError(
                "Cloud LLM answered in an unexpected format. "
                f"Raw reply: {str(data)[:300]}"
            ) from exc
        if not text:
            raise LLMError("Cloud LLM returned an empty reply.")
        return text


def get_provider() -> LLMProvider:
    """Build the provider named by GHOST_LLM_PROVIDER."""
    if config.LLM_PROVIDER == "cloud":
        return CloudProvider()
    return OllamaProvider()
