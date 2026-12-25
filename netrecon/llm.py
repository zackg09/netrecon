"""Thin LLM client.

Provider-agnostic via the OpenAI SDK's chat-completions + tool-calling format,
which OpenAI, OpenRouter, and most local servers (Ollama, LM Studio) all speak.
Point it at whatever you have by setting LLM_API_KEY / LLM_MODEL / LLM_BASE_URL.
"""

from __future__ import annotations

import os

from openai import OpenAI


def make_client() -> OpenAI:
    api_key = os.environ.get("LLM_API_KEY")
    base_url = os.environ.get("LLM_BASE_URL")
    if not api_key:
        if base_url:
            # Local servers (Ollama, LM Studio) ignore the key — use a placeholder
            # so you can run with no signup and no cost.
            api_key = "local"
        else:
            raise RuntimeError(
                "No LLM configured. Set LLM_API_KEY for a cloud provider, or "
                "LLM_BASE_URL for a local one (e.g. Ollama at "
                "http://localhost:11434/v1). See .env.example."
            )
    kwargs: dict = {"api_key": api_key}
    if base_url:
        kwargs["base_url"] = base_url
    return OpenAI(**kwargs)


def model_name() -> str:
    # Override in .env. This default is just a placeholder — set LLM_MODEL
    # to whatever your provider exposes.
    return os.environ.get("LLM_MODEL", "gpt-4o")
