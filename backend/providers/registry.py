"""Provider selection and registry for NETSCOPE's single-active-provider model."""

from __future__ import annotations

from .anthropic_provider import AnthropicProvider
from .base import BaseProvider
from .errors import ProviderNotConfiguredError
from .gemini_provider import GeminiProvider
from .noop_provider import NoOpProvider


def get_active_provider(settings) -> BaseProvider:
    """Select the active installed provider for this local installation.

    Rules:
    - One active provider per installation.
    - If AI_PROVIDER is set, use it if its key exists.
    - If AI_PROVIDER is not set but ANTHROPIC_API_KEY is present, keep Anthropic.
    - If no provider key exists, use the no-cloud path.
    - Do not silently switch providers when a configured provider is missing its key.
    """

    requested_provider = (settings.AI_PROVIDER or "").strip().lower()

    if requested_provider == "anthropic":
        if not _has_anthropic_key(settings):
            raise ProviderNotConfiguredError(
                "AI_PROVIDER=anthropic is configured, but ANTHROPIC_API_KEY is empty"
            )
        return AnthropicProvider(settings)

    if requested_provider == "gemini":
        if not _has_gemini_key(settings):
            raise ProviderNotConfiguredError(
                "AI_PROVIDER=gemini is configured, but GEMINI_API_KEY is empty"
            )
        return GeminiProvider(settings)

    if requested_provider == "":
        # Implicit legacy case: no explicit provider selected, but Anthropic key exists.
        # Gemini is only used when AI_PROVIDER=gemini is set explicitly.
        if _has_anthropic_key(settings):
            return AnthropicProvider(settings)
        return NoOpProvider()

    # Unknown or future provider without a key for this phase.
    raise ProviderNotConfiguredError(
        f"AI_PROVIDER='{requested_provider}' is configured, but its key is missing"
    )


def _has_anthropic_key(settings) -> bool:
    return bool((settings.ANTHROPIC_API_KEY or "").strip())


def _has_gemini_key(settings) -> bool:
    return bool((getattr(settings, "GEMINI_API_KEY", "") or "").strip())


def get_provider_id(provider: BaseProvider) -> str:
    return provider.provider_id()
