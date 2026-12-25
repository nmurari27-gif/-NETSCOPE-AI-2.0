"""Shared sanitized cloud request builder and consent preview digest (Phase 2B.3)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Dict, List

from privacy import (
    UNTRUSTED_EVIDENCE_BEGIN,
    UNTRUSTED_EVIDENCE_END,
    EvidenceSanitizer,
    compose_trusted_system_prompt,
    compute_evidence_digest,
    render_untrusted_evidence,
    sanitize_history_messages,
)

DIGEST_VERSION = "netscope-cloud-preview-v1"

CLOUD_PREVIEW_NOTICE = (
    "Approval applies only to this exact sanitized preview, investigation and provider. "
    "If the message, conversation history, capture evidence, selected packet, provider or model changes, "
    "the approval is invalid and a new preview is required. No approval is reused for unrelated investigations."
)

GEMINI_PRIVACY_WARNING = (
    "Google Gemini API privacy warning: When you use the unpaid/free tier of the Gemini API, "
    "Google uses the content you submit (including prompts, system instructions and files) and the generated responses "
    "to provide, improve and develop Google products and services and machine learning technologies. "
    "Human reviewers may read, annotate and process your inputs and outputs. "
    "Do not send sensitive, confidential or personal information. "
    "You must be 18 years of age or older to use the Gemini API, and API clients must not be directed to "
    "or likely to be accessed by people under 18. "
    "Use of Google AI Studio and the Gemini API is for developers building for professional or business "
    "purposes, not for consumer use. "
    "You may use only paid Gemini API services when making API clients available to users in the "
    "European Economic Area, Switzerland, or the United Kingdom. NETSCOPE does not enable billing. "
    "Review Google's current Gemini API Additional Terms of Service and your available quota and eligibility "
    "in Google AI Studio before approving transmission. "
    "NETSCOPE uses only the Gemini API key you configure in backend/.env. Create your own key in Google AI Studio "
    "(https://aistudio.google.com/apikey) and never commit it. NETSCOPE never enables paid billing automatically."
)

ANTHROPIC_PRIVACY_WARNING = (
    "Anthropic Claude API privacy warning: Your sanitized request content is sent to Anthropic using the API key "
    "configured in backend/.env on this installation. Review Anthropic's current terms of service and privacy policy, "
    "and your own Anthropic account data settings, before approving transmission. Do not send sensitive, confidential "
    "or personal information that you are not permitted to share. Original captures and credentials stay on this machine."
)


def get_privacy_warning(provider_id: str) -> str:
    if provider_id == "gemini":
        return GEMINI_PRIVACY_WARNING
    if provider_id == "anthropic":
        return ANTHROPIC_PRIVACY_WARNING
    return "Review the cloud provider's current terms of service and privacy policy before approving transmission."


def get_provider_model(settings: Any, provider_id: str) -> str:
    if provider_id == "gemini":
        return (getattr(settings, "GEMINI_MODEL", "") or "gemini-3.8-flash").strip()
    if provider_id == "anthropic":
        return (getattr(settings, "ANTHROPIC_MODEL", "") or "claude-sonnet-4-5").strip()
    return ""


def get_provider_max_output_tokens(settings: Any, provider_id: str) -> int:
    if provider_id == "gemini":
        return int(getattr(settings, "GEMINI_MAX_OUTPUT_TOKENS", 1024))
    return 1500


def get_provider_max_context_chars(settings: Any, provider_id: str) -> int:
    if provider_id == "gemini":
        return int(getattr(settings, "GEMINI_MAX_CONTEXT_CHARS", 12000))
    return 50000


def known_secrets_from_settings(settings: Any) -> List[str]:
    secrets: List[str] = []
    for name in ("ANTHROPIC_API_KEY", "GEMINI_API_KEY", "JWT_SECRET", "ADMIN_SECRET_KEY"):
        value = getattr(settings, name, "")
        if value:
            secrets.append(str(value))
    return secrets


def truncate_rendered_evidence(rendered_evidence: str, max_chars: int) -> str:
    """Keep the untrusted data block intact and within the configured context limit."""
    if max_chars <= 0 or len(rendered_evidence) <= max_chars:
        return rendered_evidence

    begin = f"{UNTRUSTED_EVIDENCE_BEGIN}\n"
    end = f"\n{UNTRUSTED_EVIDENCE_END}"
    marker = "\n[evidence truncated to the configured context limit]\n"
    if rendered_evidence.startswith(begin) and rendered_evidence.endswith(end):
        body = rendered_evidence[len(begin):-len(end)]
    else:
        body = rendered_evidence
    keep = max_chars - len(begin) - len(end) - len(marker)
    if keep < 0:
        keep = 0
    return f"{begin}{body[:keep].rstrip()}{marker}{end}"


def compute_preview_digest(
    provider_id: str,
    model: str,
    system_prompt: str,
    messages: List[Dict[str, str]],
    max_output_tokens: int,
) -> str:
    """Digest of the exact sanitized request that the user previews and approves."""
    payload = {
        "version": DIGEST_VERSION,
        "provider": provider_id,
        "model": model,
        "system_prompt": system_prompt,
        "messages": messages,
        "max_output_tokens": int(max_output_tokens),
    }
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CloudRequestPreview:
    provider: str
    model: str
    investigation_id: str
    system_prompt: str
    rendered_evidence: str
    messages: List[Dict[str, str]]
    preview_digest: str
    evidence_digest: str
    privacy_warning: str
    max_output_tokens: int


def build_cloud_request(
    *,
    provider_id: str,
    settings: Any,
    investigation_id: str,
    system_instructions: str,
    raw_messages: List[Dict[str, str]],
    capture_row: Any,
    summary: Dict[str, Any],
    selected_pkt: Any,
    relevant_packets: List[Any],
) -> CloudRequestPreview:
    """Build the exact sanitized request used for both preview and transmission."""
    model = get_provider_model(settings, provider_id)
    max_output_tokens = get_provider_max_output_tokens(settings, provider_id)
    max_context_chars = get_provider_max_context_chars(settings, provider_id)

    sanitizer = EvidenceSanitizer(
        investigation_id=investigation_id,
        known_secrets=known_secrets_from_settings(settings),
    )
    evidence = sanitizer.sanitize_capture_context(
        capture_row=capture_row,
        summary=summary,
        selected_pkt=selected_pkt,
        relevant_packets=relevant_packets,
    )
    evidence_digest = compute_evidence_digest(evidence)
    rendered_evidence = truncate_rendered_evidence(
        render_untrusted_evidence(evidence), max_context_chars
    )
    sanitized_messages = sanitize_history_messages(raw_messages, sanitizer)
    system_prompt = compose_trusted_system_prompt(system_instructions, rendered_evidence)
    preview_digest = compute_preview_digest(
        provider_id=provider_id,
        model=model,
        system_prompt=system_prompt,
        messages=sanitized_messages,
        max_output_tokens=max_output_tokens,
    )
    return CloudRequestPreview(
        provider=provider_id,
        model=model,
        investigation_id=investigation_id,
        system_prompt=system_prompt,
        rendered_evidence=rendered_evidence,
        messages=sanitized_messages,
        preview_digest=preview_digest,
        evidence_digest=evidence_digest,
        privacy_warning=get_privacy_warning(provider_id),
        max_output_tokens=max_output_tokens,
    )
