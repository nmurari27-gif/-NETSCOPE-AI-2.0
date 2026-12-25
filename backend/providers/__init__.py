"""Provider-independent AI contract for NETSCOPE."""

from __future__ import annotations

from .base import AIRequest, AIResponse, BaseProvider
from .errors import (
    ProviderAuthError,
    ProviderError,
    ProviderNotConfiguredError,
    ProviderQuotaError,
    ProviderRateLimitError,
    ProviderTimeoutError,
    ProviderUnavailableError,
)


def _provider_instance_from_adapter(adapter_cls, settings) -> BaseProvider:
    instance = adapter_cls(settings)
    if not isinstance(instance, BaseProvider):
        raise TypeError(f"Provider adapter must be a BaseProvider, got {type(instance).__name__}")
    return instance


__all__ = [
    "AIRequest",
    "AIResponse",
    "BaseProvider",
    "ProviderAuthError",
    "ProviderError",
    "ProviderNotConfiguredError",
    "ProviderQuotaError",
    "ProviderRateLimitError",
    "ProviderTimeoutError",
    "ProviderUnavailableError",
    "_provider_instance_from_adapter",
]
