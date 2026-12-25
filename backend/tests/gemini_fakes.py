"""Synthetic fakes for the Google GenAI SDK used in backend tests."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import httpx
from google.genai import errors as genai_errors


class FakeGeminiModels:
    def __init__(self, *, response=None, error=None, timeout=False, connection_error=False):
        self.response = response
        self.error = error
        self.timeout = timeout
        self.connection_error = connection_error
        self.calls = []

    async def generate_content(self, **kwargs):
        self.calls.append(kwargs)
        if self.timeout:
            raise asyncio.TimeoutError()
        if self.connection_error:
            raise httpx.ConnectError("connection failed")
        if self.error is not None:
            raise self.error
        return self.response


class FakeGeminiClientFactory:
    def __init__(self, *, response=None, error=None, timeout=False, connection_error=False):
        self.init_calls = []
        self.models = FakeGeminiModels(
            response=response,
            error=error,
            timeout=timeout,
            connection_error=connection_error,
        )

    def __call__(self, **kwargs):
        self.init_calls.append(kwargs)
        return SimpleNamespace(aio=SimpleNamespace(models=self.models))


def make_gemini_response(
    text="Gemini reply",
    *,
    finish_reason="STOP",
    with_usage=True,
):
    response = SimpleNamespace()
    response.text = text
    response.candidates = [
        SimpleNamespace(
            finish_reason=finish_reason,
            content=SimpleNamespace(parts=[SimpleNamespace(text=text or "")]),
        )
    ]
    if with_usage:
        response.usage_metadata = SimpleNamespace(
            prompt_token_count=21,
            candidates_token_count=9,
            total_token_count=30,
        )
    else:
        response.usage_metadata = None
    return response


def make_malformed_gemini_response():
    return SimpleNamespace(text=None, candidates=None, usage_metadata=None)


def make_gemini_error(status_code, message, *, error_status="ERROR", headers=None):
    payload = {
        "error": {
            "code": status_code,
            "message": message,
            "status": error_status,
        }
    }
    if status_code >= 500:
        exc = genai_errors.ServerError(status_code, payload)
    else:
        exc = genai_errors.ClientError(status_code, payload)
    if headers:
        exc.headers = headers
    return exc
