from __future__ import annotations

import os
from typing import Optional

from langchain_core.language_models.chat_models import BaseChatModel

DEFAULT_MODELS = {
    "openai": "gpt-4o",
    "anthropic": "claude-3-5-sonnet-latest",
    "ollama": "llama3.1",
}


def get_llm(
    provider: Optional[str] = None,
    model: Optional[str] = None,
    temperature: float = 0.0,
) -> BaseChatModel:
    """
    Create a LangChain chat model for the configured LLM provider.

    Supported providers (via LLM_PROVIDER env var or `provider` arg):
      - "openai"    (default, requires OPENAI_API_KEY)
      - "anthropic" (requires ANTHROPIC_API_KEY + langchain-anthropic)
      - "ollama"    (local models via OLLAMA_BASE_URL + langchain-ollama)
    """
    selected_provider = (provider or os.getenv("LLM_PROVIDER", "openai")).strip().lower()
    selected_model = (model or os.getenv("LLM_MODEL") or DEFAULT_MODELS.get(selected_provider, "")).strip()

    if selected_provider == "openai":
        from langchain_openai import ChatOpenAI

        return ChatOpenAI(model=selected_model or DEFAULT_MODELS["openai"], temperature=temperature)

    if selected_provider == "anthropic":
        try:
            from langchain_anthropic import ChatAnthropic
        except ImportError as exc:
            raise ImportError(
                "Anthropic provider requires 'langchain-anthropic'. "
                "Install it with: pip install langchain-anthropic"
            ) from exc
        return ChatAnthropic(
            model=selected_model or DEFAULT_MODELS["anthropic"],
            temperature=temperature,
        )

    if selected_provider == "ollama":
        try:
            from langchain_ollama import ChatOllama
        except ImportError as exc:
            raise ImportError(
                "Ollama provider requires 'langchain-ollama'. "
                "Install it with: pip install langchain-ollama"
            ) from exc
        base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
        return ChatOllama(
            model=selected_model or DEFAULT_MODELS["ollama"],
            temperature=temperature,
            base_url=base_url,
        )

    supported = ", ".join(sorted(DEFAULT_MODELS.keys()))
    raise ValueError(
        f"Unsupported LLM_PROVIDER '{selected_provider}'. Supported providers: {supported}"
    )
