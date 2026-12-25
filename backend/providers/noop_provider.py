"""No-cloud provider for installations with no configured provider key."""

from __future__ import annotations

from typing import List

from .base import AIRequest, AIResponse, BaseProvider

NO_CLOUD_SIGNAL = "CLOUD_AI_NOT_CONFIGURED"


class NoOpProvider(BaseProvider):
    """Return a controlled no-cloud signal instead of fabricating AI results.

    Chatbot.py is responsible for interpreting this signal and running the
    grounded local fallback when appropriate. This provider never invents answers.
    """

    def provider_id(self) -> str:
        return "noop"

    def supported_models(self) -> List[str]:
        return []

    async def send_request(self, request: AIRequest, timeout_seconds: float) -> AIResponse:
        # Do not build a fake LLM answer. Return a small structural signal so the
        # caller can decide to use local deterministic analysis.
        return AIResponse(
            provider=self.provider_id(),
            model="",
            text=NO_CLOUD_SIGNAL,
            usage={},
            truncated=False,
        )
