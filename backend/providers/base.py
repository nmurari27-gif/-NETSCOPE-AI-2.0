"""Provider-independent AI contract for NETSCOPE."""

from __future__ import annotations

from typing import Any, Dict, List, Optional


class AIRequest:
    """Minimal normalized request shape shared by all providers in this phase."""

    def __init__(
        self,
        provider: str,
        model: str,
        system_prompt: str,
        messages: List[Dict[str, str]],
        max_output_tokens: int = 1500,
    ) -> None:
        self.provider = provider
        self.model = model
        self.system_prompt = system_prompt
        self.messages = messages
        self.max_output_tokens = max_output_tokens

    def to_snapshot(self) -> Dict[str, Any]:
        """Safe diagnostic snapshot used only for local audit/debug, never for credential export."""
        return {
            "provider": self.provider,
            "model": self.model,
            "message_count": len(self.messages),
            "max_output_tokens": self.max_output_tokens,
        }


class AIResponse:
    """Normalized successful response shape."""

    def __init__(
        self,
        provider: str,
        model: str,
        text: str,
        usage: Optional[Dict[str, Any]] = None,
        truncated: bool = False,
    ) -> None:
        self.provider = provider
        self.model = model
        self.text = text
        self.usage = usage or {}
        self.truncated = truncated


class BaseProvider:
    """Contract that every installed provider adapter must satisfy.

    Chatbot code depends only on this interface. Provider-specific SDKs stay
    inside the adapter that implements it.
    """

    def provider_id(self) -> str:
        raise NotImplementedError

    def supported_models(self) -> List[str]:
        raise NotImplementedError

    async def send_request(self, request: AIRequest, timeout_seconds: float) -> AIResponse:
        raise NotImplementedError
