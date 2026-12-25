"""Additional Phase 2C.1 validation tests: malformed data, concurrency, no-cloud guarantee."""

import asyncio

import httpx

from cloud_context import known_secrets_from_settings
from consent import cloud_consent_manager
from tests.test_investigations_api import (
    LIFECYCLE,
    SAMPLE_PCAP,
    _get_user_id,
    _insert_capture_without_packets,
    _insert_scan,
    _package_serialized,
    _upload_sample,
)


async def test_malformed_capture_summary_is_handled_safely(admin_client: httpx.AsyncClient):
    owner_id = await _get_user_id("admin@netscope.test")

    broken_json_id = await _insert_capture_without_packets(owner_id, "{not valid json")
    resp = await admin_client.post("/investigations", json={"capture_id": broken_json_id})
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["status"] == "completed"
    assert body["findings"] == []
    assert any("could not be parsed as JSON" in item for item in body["limitations"])
    assert any("no stored packet records" in item for item in body["limitations"])

    # Non-list / non-dict summary members must be skipped without inventing findings.
    malformed_activity_id = await _insert_capture_without_packets(
        owner_id,
        {
            "suspicious_activity": [
                "not-a-dict",
                123,
                {"title": "Partial Historical Entry"},
            ]
        },
    )
    resp2 = await admin_client.post("/investigations", json={"capture_id": malformed_activity_id})
    assert resp2.status_code == 201, resp2.text
    body2 = resp2.json()
    assert body2["status"] == "completed"
    assert body2["findings_count"] == 1
    finding = body2["findings"][0]
    assert finding["rule_id"] == "NS-R201"
    assert finding["title"] == "Partial Historical Entry"
    assert finding["severity"] == "INFORMATIONAL"
    assert finding["supporting_evidence_ids"] == [
        f"capture:{malformed_activity_id}",
        f"historical_finding:{malformed_activity_id}:2",
    ]


async def test_concurrent_investigations_are_isolated_and_persisted(admin_client: httpx.AsyncClient):
    analysis = await _upload_sample(admin_client)
    capture_id = analysis["capture_id"]

    responses = await asyncio.gather(
        *[
            admin_client.post("/investigations", json={"capture_id": capture_id, "title": f"Concurrent {i}"})
            for i in range(3)
        ]
    )
    assert all(r.status_code == 201 for r in responses), [r.text for r in responses]
    bodies = [r.json() for r in responses]
    ids = [b["id"] for b in bodies]
    assert len(set(ids)) == 3
    for body in bodies:
        assert body["status"] == "completed"
        assert [e["status"] for e in body["events"]] == LIFECYCLE
        assert body["findings_count"] == bodies[0]["findings_count"]
        assert body["evidence_count"] == bodies[0]["evidence_count"]
        evidence_ids = {ev["evidence_id"] for ev in body["evidence"]}
        for finding in body["findings"]:
            assert set(finding["supporting_evidence_ids"]).issubset(evidence_ids)

    # Each investigation has its own evidence and finding rows.
    for body in bodies:
        detail = await admin_client.get(f"/investigations/{body['id']}")
        assert detail.status_code == 200
        assert detail.json()["evidence_count"] == body["evidence_count"]
        assert len(detail.json()["findings"]) == body["findings_count"]


async def test_deterministic_investigation_makes_no_provider_or_cloud_call(
    admin_client: httpx.AsyncClient, monkeypatch
):
    def _forbidden(*args, **kwargs):
        raise AssertionError("Investigation engine must not call an AI provider")

    monkeypatch.setattr("providers.registry.get_active_provider", _forbidden)
    monkeypatch.setattr("providers.anthropic_provider.AnthropicProvider.send_request", _forbidden)
    monkeypatch.setattr("providers.gemini_provider.GeminiProvider.send_request", _forbidden)
    monkeypatch.setattr("config.settings.ANTHROPIC_API_KEY", "")
    monkeypatch.setattr("config.settings.GEMINI_API_KEY", "")
    monkeypatch.setattr("config.settings.AI_PROVIDER", "")

    analysis = await _upload_sample(admin_client)
    resp = await admin_client.post("/investigations", json={"capture_id": analysis["capture_id"]})
    assert resp.status_code == 201, resp.text
    inv = resp.json()
    assert inv["status"] == "completed"
    assert inv["findings"], "raw sample capture should produce real engine findings"

    # No consent was requested or granted for this investigation.
    assert cloud_consent_manager.get(inv["id"]) is None

    package = (await admin_client.get(f"/investigations/{inv['id']}/package")).json()
    assert package["cloud_transmission_requested"] is False
    assert package["consent_required_for_cloud"] is True
    assert package["investigation"]["id"] == inv["id"]

    # Known configured secrets never appear in the sanitized package.
    serialized = _package_serialized(package)
    for secret in known_secrets_from_settings(__import__("config").settings):
        assert secret not in serialized


async def test_failed_scan_is_recorded_as_limitation_not_a_finding(user_client: httpx.AsyncClient, tokens):
    owner_id = await _get_user_id("analyst@netscope.test")
    scan_id, result_ids = await _insert_scan(
        owner_id, status="failed", results=[{"port": 23}], target="127.0.0.1"
    )
    resp = await user_client.post("/investigations", json={"scan_id": scan_id})
    assert resp.status_code == 201, resp.text
    inv = resp.json()
    assert inv["status"] == "completed"
    assert inv["findings"] == []
    assert inv["evidence_count"] == 1
    assert inv["evidence"][0]["evidence_id"] == f"scan:{scan_id}"
    assert any("status 'failed'" in item for item in inv["limitations"])
    assert any("synthetic failure" in item for item in inv["limitations"])
    assert all(f"scan_result:{rid}" not in {ev["evidence_id"] for ev in inv["evidence"]} for rid in result_ids)
