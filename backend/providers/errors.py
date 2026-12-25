"""Normalized provider errors for NETSCOPE's provider interface."""

from typing import Optional


class ProviderError(Exception):
    """Base class for provider adapter failures.

    Chatbot code maps these to stable HTTP outcomes, not to provider-specific details.
    """

    def __init__(self, message: str, *, retry_after_seconds: Optional[float] = None) -> None:
        super().__init__(message)
        self.message = message
        self.retry_after_seconds = retry_after_seconds

    def __str__(self) -> str:
        return self.message


class ProviderNotConfiguredError(ProviderError):
    """Raised when a requested provider is selected but its key is missing."""


class ProviderUnavailableError(ProviderError):
    """Provider was unreachable or its SDK could not connect."""


class ProviderAuthError(ProviderError):
    """Provider rejected the supplied credentials."""


class ProviderRateLimitError(ProviderError):
    """Provider returned a rate-limit response.

    Distinguishable from quota exhaustion where the provider response supports that.
    """


class ProviderQuotaError(ProviderError):
    """Provider rejected the request because of quota or free-tier exhaustion."""


class ProviderTimeoutError(ProviderError):
    """Provider request did not complete within the allowed time."""


def is_retryable(error: ProviderError) -> bool:
    """Only controlled, provider-suggested retries are treated as retryable here.

    This phase does not implement automatic retry loops; it only captures the hint.
    """
    return bool(error.retry_after_seconds)
