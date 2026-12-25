"""End-to-end API tests for the deterministic investigation engine (Phase 2C.1)."""

import asyncio
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import httpx
from sqlalchemy import func, select

from database import AsyncSessionLocal, engine
from models import (
    CapturePacket,
    Investigation,
    InvestigationEvent,
    InvestigationEvidence,
    InvestigationFinding,
    PacketCapture,
    ScanJob,
    ScanResult,
    User,
)

BACKEND_DIR = Path(__file__).resolve().parents[1]
SAMPLE_PCAP = BACKEND_DIR / "samples" / "sample_capture.pcap"
LIFECYCLE = ["created", "collecting_evidence", "analyzing", "findings_available", "completed"]
REQUIRED_FINDING_FIELDS = (
    "finding_id",
    "rule_id",
    "title",
    "description",
    "severity",
    "supporting_evidence_ids",
    "detection_method",
    "occurred_at",
    "confidence",
    "limitations",
    "recommended_action",
)


async def _upload_sample(client: httpx.AsyncClient) -> dict:
    resp = await client.post(
        "/captures/upload",
        files={"file": ("sample_capture.pcap", SAMPLE_PCAP.read_bytes(), "application/vnd.tcpdump.pcap")},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _get_user_id(email: str) -> int:
    async with AsyncSessionLocal() as session:
        res = await session.execute(select(User).where(User.email == email))
        return res.scalar_one().id


async def _insert_scan(
    owner_id: int,
    *,
    status: str = "completed",
    results: list | None = None,
    target: str = "127.0.0.1",
    target_type: str = "ip",
) -> tuple[str, list[int]]:
    job_id = uuid4().hex
    now = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as session:
        session.add(
            ScanJob(
                id=job_id,
                target=target,
                target_type=target_type,
                status=status,
                created_by_id=owner_id,
                created_at=now,
                completed_at=now if status in ("completed", "failed") else None,
                error_message="synthetic failure" if status == "failed" else None,
            )
        )
        await session.flush()
        result_ids: list[int] = []
        for item in results or []:
            row = ScanResult(
                job_id=job_id,
                ip_address=item.get("ip", "127.0.0.1"),
                port=item["port"],
                protocol="tcp",
                state=item.get("state", "open"),
                service=item.get("service", "synthetic"),
                banner=item.get("banner"),
                scanned_at=now,
            )
            session.add(row)
            await session.flush()
            result_ids.append(row.id)
        await session.commit()
    return job_id, result_ids


async def _insert_capture_without_packets(owner_id: int, summary: dict | str) -> str:
    capture_id = uuid4().hex
    summary_raw = summary if isinstance(summary, str) else json.dumps(summary)
    async with AsyncSessionLocal() as session:
        session.add(
            PacketCapture(
                id=capture_id,
                user_id=owner_id,
                filename="historical_only.pcap",
                file_size_bytes=64,
                engine="binary",
                tshark_available=False,
                total_packets=5,
                total_bytes=300,
                duration_seconds=1.0,
                severity="MEDIUM",
                summary_json=summary_raw,
                created_at=datetime.now(timezone.utc),
            )
        )
        await session.commit()
    return capture_id


def _package_serialized(package: dict) -> str:
    return json.dumps(package, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


async def test_investigation_endpoints_require_auth(client: httpx.AsyncClient):
    assert (await client.get("/investigations")).status_code == 401
    assert (await client.post("/investigations", json={})).status_code == 401
    assert (await client.get("/investigations/does-not-exist")).status_code == 401
    assert (await client.get("/investigations/does-not-exist/evidence")).status_code == 401
    assert (await client.get("/investigations/does-not-exist/package")).status_code == 401


async def test_empty_investigation_completes_without_findings(admin_client: httpx.AsyncClient):
    resp = await admin_client.post("/investigations", json={})
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["status"] == "completed"
    assert body["title"] == "Investigation (no evidence sources)"
    assert body["findings"] == []
    assert body["evidence"] == []
    assert body["findings_count"] == 0
    assert body["evidence_count"] == 0
    assert body["highest_severity"] is None
    assert body["completed_at"]
    assert [e["status"] for e in body["events"]] == LIFECYCLE
    assert any("No packet capture was selected" in item for item in body["limitations"])
    assert any("No scanner job was selected" in item for item in body["limitations"])

    detail = await admin_client.get(f"/investigations/{body['id']}")
    assert detail.status_code == 200
    assert detail.json()["status"] == "completed"

    evidence = await admin_client.get(f"/investigations/{body['id']}/evidence")
    assert evidence.status_code == 200
    assert evidence.json() == []

    package_resp = await admin_client.get(f"/investigations/{body['id']}/package")
    assert package_resp.status_code == 200
    package = package_resp.json()
    assert package["consent_required_for_cloud"] is True
    assert package["cloud_transmission_requested"] is False
    assert package["findings"] == []
    assert package["evidence"]["capture"] is None
    assert package["evidence"]["scan"] is None
    assert re.fullmatch(r"[0-9a-f]{64}", package["evidence_digest"])


async def test_sample_capture_investigation_is_traceable_and_deterministic(
    admin_client: httpx.AsyncClient, monkeypatch
):
    monkeypatch.setattr("config.settings.ANTHROPIC_API_KEY", "")
    monkeypatch.setattr("config.settings.GEMINI_API_KEY", "")
    monkeypatch.setattr("config.settings.AI_PROVIDER", "")

    analysis = await _upload_sample(admin_client)
    capture_id = analysis["capture_id"]

    created = await admin_client.post("/investigations", json={"capture_id": capture_id})
    assert created.status_code == 201, created.text
    inv = created.json()

    assert inv["status"] == "completed"
    assert inv["capture_id"] == capture_id
    assert inv["scan_id"] is None
    assert inv["title"] == "Investigation: sample_capture.pcap"
    assert inv["packets_analyzed"] == analysis["total_packets"]
    assert inv["packets_total"] == analysis["total_packets"]
    assert inv["completed_at"]
    assert [e["status"] for e in inv["events"]] == LIFECYCLE
    assert inv["findings"], "sample capture should produce deterministic findings"

    evidence_ids = {ev["evidence_id"] for ev in inv["evidence"]}
    assert f"capture:{capture_id}" in evidence_ids
    assert any(eid.startswith(f"packet:{capture_id}:") for eid in evidence_ids)
    assert any(eid.startswith(f"historical_finding:{capture_id}:") for eid in evidence_ids)
    assert inv["evidence_count"] == len(inv["evidence"])

    for finding in inv["findings"]:
        for field in REQUIRED_FINDING_FIELDS:
            assert field in finding
        assert finding["finding_id"].startswith("FND-")
        assert finding["severity"] in {"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
        assert finding["title"] and finding["description"]
        assert finding["detection_method"] and finding["confidence"]
        assert finding["limitations"] and finding["recommended_action"]
        assert finding["supporting_evidence_ids"]
        assert set(finding["supporting_evidence_ids"]).issubset(evidence_ids), finding["finding_id"]

    rule_ids = {f["rule_id"] for f in inv["findings"]}
    assert "NS-R001" in rule_ids
    assert "NS-R002" in rule_ids

    # The stored capture-summary findings were linked to the packet-derived rules.
    assert "NS-R201" not in rule_ids
    assert any(
        eid.startswith(f"historical_finding:{capture_id}:")
        for f in inv["findings"]
        for eid in f["supporting_evidence_ids"]
    )

    # Evidence endpoint exposes complete stored payloads for every reference.
    ev_resp = await admin_client.get(f"/investigations/{inv['id']}/evidence")
    assert ev_resp.status_code == 200
    ev_rows = ev_resp.json()
    assert {row["evidence_id"] for row in ev_rows} == evidence_ids
    packet_rows = [row for row in ev_rows if row["source_type"] == "packet"]
    assert len(packet_rows) == analysis["total_packets"]
    assert {"frame_number", "source_ip", "dest_ip", "protocol"}.issubset(packet_rows[0]["payload"].keys())

    # Listing includes the investigation.
    listing = await admin_client.get("/investigations")
    assert listing.status_code == 200
    assert any(item["id"] == inv["id"] for item in listing.json())

    # Package is sanitized, bounded, marked as not transmitted, and stable.
    pkg1 = (await admin_client.get(f"/investigations/{inv['id']}/package")).json()
    pkg2 = (await admin_client.get(f"/investigations/{inv['id']}/package")).json()
    assert pkg1["evidence_digest"] == pkg2["evidence_digest"]
    assert pkg1["consent_required_for_cloud"] is True
    assert pkg1["cloud_transmission_requested"] is False
    assert pkg1["bounds"]["truncated"] is False
    assert len(pkg1["findings"]) == len(inv["findings"])
    assert pkg1["evidence"]["capture"]["packets_included"] == min(
        50, analysis["total_packets"]
    )
    serialized = _package_serialized(pkg1)
    raw_ips = [
        item["ip"]
        for item in analysis["source_ips"] + analysis["dest_ips"]
        if item.get("ip") and item["ip"] != "-"
    ]
    assert raw_ips
    for ip in raw_ips:
        assert ip not in serialized
    assert "HOST_" in serialized
    assert "source_ip" not in serialized


async def test_package_is_truncated_to_configured_character_bound(
    admin_client: httpx.AsyncClient, monkeypatch
):
    analysis = await _upload_sample(admin_client)
    inv = (await admin_client.post("/investigations", json={"capture_id": analysis["capture_id"]})).json()
    monkeypatch.setattr("config.settings.INVESTIGATION_PACKAGE_MAX_CHARS", 7000)

    resp = await admin_client.get(f"/investigations/{inv['id']}/package")
    assert resp.status_code == 200
    package = resp.json()
    assert package["bounds"]["max_serialized_chars"] == 7000
    assert package["bounds"]["truncated"] is True
    assert len(_package_serialized(package)) <= 7000
    assert package["findings"], "findings are kept ahead of bulk packet rows"
    assert re.fullmatch(r"[0-9a-f]{64}", package["evidence_digest"])


async def test_scan_evidence_integration_and_secret_redaction(
    user_client: httpx.AsyncClient, tokens, monkeypatch
):
    owner_id = await _get_user_id("analyst@netscope.test")
    secret = "sk-test-secret-sentinel-1234567890"
    monkeypatch.setattr("config.settings.GEMINI_API_KEY", secret)
    ports = [23, 4444, 80, 443, 8000, 8080, 8443, 8888]
    results = [
        {"port": port, "service": "telnet" if port == 23 else "synthetic", "banner": f"banner {secret}"}
        for port in ports
    ]
    scan_id, result_ids = await _insert_scan(owner_id, status="completed", results=results, target="127.0.0.1")

    resp = await user_client.post("/investigations", json={"scan_id": scan_id})
    assert resp.status_code == 201, resp.text
    inv = resp.json()
    assert inv["status"] == "completed"
    assert inv["title"] == "Investigation: scan 127.0.0.1"
    assert inv["scan_id"] == scan_id
    assert inv["capture_id"] is None
    assert [e["status"] for e in inv["events"]] == LIFECYCLE

    evidence_ids = {ev["evidence_id"] for ev in inv["evidence"]}
    assert f"scan:{scan_id}" in evidence_ids
    for rid in result_ids:
        assert f"scan_result:{rid}" in evidence_ids
    assert inv["evidence_count"] == 1 + len(result_ids)

    findings = inv["findings"]
    high_risk = [f for f in findings if f["rule_id"] == "NS-R101"]
    assert {f["title"] for f in high_risk} == {
        "Open High-Risk Port 23 Observed by Scanner (Telnet (Cleartext Remote Access))",
        "Open High-Risk Port 4444 Observed by Scanner (Metasploit / Reverse Shell Default Port)",
    }
    for finding in findings:
        assert set(finding["supporting_evidence_ids"]).issubset(evidence_ids)
        assert finding["limitations"]
    assert any(f["rule_id"] == "NS-R102" for f in findings)
    assert any("reachability" in f["limitations"] for f in high_risk)
    assert inv["highest_severity"] == "HIGH"
    assert inv["severity_counts"]["HIGH"] == 2

    package_resp = await user_client.get(f"/investigations/{inv['id']}/package")
    assert package_resp.status_code == 200
    serialized = _package_serialized(package_resp.json())
    assert secret not in serialized
    assert "REDACTED" in serialized
    assert "127.0.0.1" not in serialized
    assert "HOST_" in serialized


async def test_capture_and_scan_are_correlated_for_matching_host_port(admin_client: httpx.AsyncClient):
    analysis = await _upload_sample(admin_client)
    capture_id = analysis["capture_id"]

    packets_resp = await admin_client.get(
        f"/captures/{capture_id}/packets", params={"page": 1, "page_size": 100}
    )
    assert packets_resp.status_code == 200
    packets = packets_resp.json()["packets"]
    target_packet = next(
        (p for p in packets if p.get("dest_port") == 23 and p.get("dest_ip") not in (None, "-")),
        None,
    )
    assert target_packet is not None, "sample capture should contain traffic to port 23"
    dest_ip = target_packet["dest_ip"]

    owner_id = await _get_user_id("admin@netscope.test")
    scan_id, result_ids = await _insert_scan(
        owner_id,
        status="completed",
        results=[{"ip": dest_ip, "port": 23, "service": "telnet"}],
        target=dest_ip,
    )

    resp = await admin_client.post(
        "/investigations", json={"capture_id": capture_id, "scan_id": scan_id}
    )
    assert resp.status_code == 201, resp.text
    inv = resp.json()
    assert inv["status"] == "completed"
    assert inv["capture_id"] == capture_id and inv["scan_id"] == scan_id

    evidence_ids = {ev["evidence_id"] for ev in inv["evidence"]}
    correlated = [f for f in inv["findings"] if f["rule_id"] == "NS-R008"]
    assert len(correlated) == 1
    finding = correlated[0]
    assert "Port 23" in finding["title"]
    assert f"scan:{scan_id}" in finding["supporting_evidence_ids"]
    assert f"scan_result:{result_ids[0]}" in finding["supporting_evidence_ids"]
    assert f"capture:{capture_id}" in finding["supporting_evidence_ids"]
    assert any(eid.startswith(f"packet:{capture_id}:") for eid in finding["supporting_evidence_ids"])
    assert set(finding["supporting_evidence_ids"]).issubset(evidence_ids)
    assert "does not prove compromise" in finding["limitations"]


async def test_pending_scan_is_a_limitation_not_a_finding(user_client: httpx.AsyncClient, tokens):
    owner_id = await _get_user_id("analyst@netscope.test")
    scan_id, _ = await _insert_scan(owner_id, status="pending", results=[], target="127.0.0.1")

    resp = await user_client.post("/investigations", json={"scan_id": scan_id})
    assert resp.status_code == 201, resp.text
    inv = resp.json()
    assert inv["status"] == "completed"
    assert inv["findings"] == []
    assert inv["evidence_count"] == 1
    assert inv["evidence"][0]["evidence_id"] == f"scan:{scan_id}"
    assert any("status 'pending'" in item for item in inv["limitations"])
    assert any("no completed scanner results" in item for item in inv["limitations"])
    assert any("No packet capture was selected" in item for item in inv["limitations"])


async def test_historical_fallback_when_capture_has_no_packet_records(admin_client: httpx.AsyncClient):
    owner_id = await _get_user_id("admin@netscope.test")
    summary = {
        "suspicious_activity": [
            {
                "title": "Custom Legacy Observation",
                "severity": "MEDIUM",
                "category": "Synthetic",
                "description": "Synthetic historical finding stored with the capture.",
                "source_ip": "10.9.9.9",
                "dest_ip": "10.9.9.10",
                "dest_port": 12345,
                "packet_count": 3,
            }
        ]
    }
    capture_id = await _insert_capture_without_packets(owner_id, summary)

    resp = await admin_client.post("/investigations", json={"capture_id": capture_id})
    assert resp.status_code == 201, resp.text
    inv = resp.json()
    assert inv["status"] == "completed"
    assert inv["packets_analyzed"] == 0
    assert inv["findings_count"] == 1
    finding = inv["findings"][0]
    assert finding["rule_id"] == "NS-R201"
    assert finding["title"] == "Custom Legacy Observation"
    assert finding["severity"] == "MEDIUM"
    assert finding["occurred_at"] is None
    assert f"capture:{capture_id}" in finding["supporting_evidence_ids"]
    assert f"historical_finding:{capture_id}:0" in finding["supporting_evidence_ids"]
    assert any("no stored packet records" in item for item in inv["limitations"])
    assert any("Selected capture has no stored packet records" in item for item in inv["limitations"])


async def test_missing_capture_and_scan_sources_are_reported_not_invented(admin_client: httpx.AsyncClient):
    owner_id = await _get_user_id("admin@netscope.test")
    inv_id = uuid4().hex
    now = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as session:
        session.add(
            Investigation(
                id=inv_id,
                user_id=owner_id,
                title="Missing sources",
                status="created",
                capture_id="missing-capture-id",
                scan_id="missing-scan-id",
                summary_json="{}",
                created_at=now,
                updated_at=now,
            )
        )
        session.add(
            InvestigationEvent(
                investigation_id=inv_id,
                status="created",
                message="Investigation record created.",
                created_at=now,
            )
        )
        await session.commit()

    from investigation_engine import run_investigation

    async with AsyncSessionLocal() as session:
        await run_investigation(session, inv_id)

    resp = await admin_client.get(f"/investigations/{inv_id}")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "completed"
    assert body["findings"] == []
    assert body["evidence"] == []
    assert body["evidence_count"] == 0
    # Original references stay stored for traceability even when the sources are missing.
    assert body["capture_id"] == "missing-capture-id"
    assert body["scan_id"] == "missing-scan-id"
    assert any("missing-capture-id" in item and "no longer available" in item for item in body["limitations"])
    assert any("missing-scan-id" in item and "no longer available" in item for item in body["limitations"])
    assert [e["status"] for e in body["events"]] == [
        "created",
        "collecting_evidence",
        "analyzing",
        "findings_available",
        "completed",
    ]


async def test_missing_capture_or_scan_reference_on_create_returns_404(admin_client: httpx.AsyncClient):
    bad_cap = await admin_client.post("/investigations", json={"capture_id": "no-such-capture"})
    assert bad_cap.status_code == 404
    bad_scan = await admin_client.post("/investigations", json={"scan_id": "no-such-scan"})
    assert bad_scan.status_code == 404


async def test_large_capture_is_capped_and_records_limitation(
    admin_client: httpx.AsyncClient, monkeypatch
):
    analysis = await _upload_sample(admin_client)
    total = analysis["total_packets"]
    assert total > 10
    monkeypatch.setattr("config.settings.INVESTIGATION_MAX_PACKETS", 10)

    resp = await admin_client.post("/investigations", json={"capture_id": analysis["capture_id"]})
    assert resp.status_code == 201, resp.text
    inv = resp.json()
    assert inv["status"] == "completed"
    assert inv["packets_analyzed"] == 10
    assert inv["packets_total"] == total
    packet_evidence = [ev for ev in inv["evidence"] if ev["source_type"] == "packet"]
    assert len(packet_evidence) == 10
    assert any(
        f"only the first 10 were analyzed" in item and "INVESTIGATION_MAX_PACKETS=10" in item
        for item in inv["limitations"]
    )
    for finding in inv["findings"]:
        assert set(finding["supporting_evidence_ids"]).issubset(
            {ev["evidence_id"] for ev in inv["evidence"]}
        )

    package = (await admin_client.get(f"/investigations/{inv['id']}/package")).json()
    assert package["evidence"]["capture"]["packets_included"] == 10
    assert package["evidence"]["capture"]["total_packets"] == total


async def test_unauthorized_investigation_access_is_blocked(initialized_app, tokens):
    admin_headers = {"Authorization": f"Bearer {tokens['admin']}"}
    user_headers = {"Authorization": f"Bearer {tokens['user']}"}
    transport = httpx.ASGITransport(app=initialized_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
        c.headers.update(admin_headers)
        analysis = await _upload_sample(c)
        admin_capture_id = analysis["capture_id"]
        admin_inv = (await c.post("/investigations", json={"capture_id": admin_capture_id})).json()

        # Non-owner cannot read, list or download another user's investigation.
        c.headers.clear()
        c.headers.update(user_headers)
        assert (await c.get(f"/investigations/{admin_inv['id']}")).status_code == 403
        assert (await c.get(f"/investigations/{admin_inv['id']}/evidence")).status_code == 403
        assert (await c.get(f"/investigations/{admin_inv['id']}/package")).status_code == 403
        user_list = (await c.get("/investigations")).json()
        assert all(item["id"] != admin_inv["id"] for item in user_list)

        # Non-owner cannot reference another user's capture or scan when creating an investigation.
        forbidden_cap = await c.post("/investigations", json={"capture_id": admin_capture_id})
        assert forbidden_cap.status_code == 403

        owner_id = await _get_user_id("admin@netscope.test")
        admin_scan_id, _ = await _insert_scan(owner_id, status="completed", results=[{"port": 23}])
        forbidden_scan = await c.post("/investigations", json={"scan_id": admin_scan_id})
        assert forbidden_scan.status_code == 403

        user_inv = (await c.post("/investigations", json={})).json()

        # Admins may inspect other users' investigations; missing IDs return 404.
        c.headers.clear()
        c.headers.update(admin_headers)
        assert (await c.get(f"/investigations/{user_inv['id']}")).status_code == 200
        assert (await c.get("/investigations/missing-investigation-id")).status_code == 404


async def test_investigation_persists_and_survives_engine_restart(admin_client: httpx.AsyncClient):
    analysis = await _upload_sample(admin_client)
    inv = (await admin_client.post("/investigations", json={"capture_id": analysis["capture_id"]})).json()
    inv_id = inv["id"]

    async with AsyncSessionLocal() as session:
        evidence_count = (
            await session.execute(
                select(func.count(InvestigationEvidence.id)).where(
                    InvestigationEvidence.investigation_id == inv_id
                )
            )
        ).scalar_one()
        finding_count = (
            await session.execute(
                select(func.count(InvestigationFinding.id)).where(
                    InvestigationFinding.investigation_id == inv_id
                )
            )
        ).scalar_one()
        event_count = (
            await session.execute(
                select(func.count(InvestigationEvent.id)).where(InvestigationEvent.investigation_id == inv_id)
            )
        ).scalar_one()
        capture_packets = (
            await session.execute(
                select(func.count(CapturePacket.id)).where(
                    CapturePacket.capture_id == analysis["capture_id"]
                )
            )
        ).scalar_one()
    assert evidence_count == inv["evidence_count"]
    assert finding_count == inv["findings_count"]
    assert event_count == len(LIFECYCLE)
    assert capture_packets == analysis["total_packets"]

    # Simulate a database engine restart: dispose pooled connections and re-read.
    await engine.dispose()
    restored = await admin_client.get(f"/investigations/{inv_id}")
    assert restored.status_code == 200
    body = restored.json()
    assert body["status"] == "completed"
    assert body["findings"] == inv["findings"]
    assert body["evidence_count"] == inv["evidence_count"]
    assert body["events"] == inv["events"]

    # Existing capture and account data remain usable.
    assert (await admin_client.get(f"/captures/{analysis['capture_id']}")).status_code == 200
    assert (await admin_client.get("/auth/me")).status_code == 200


async def test_investigation_failure_is_persisted_with_failed_lifecycle(
    admin_client: httpx.AsyncClient, monkeypatch
):
    analysis = await _upload_sample(admin_client)

    def _boom(ctx):
        raise RuntimeError("synthetic rule failure")

    monkeypatch.setattr("investigation_engine.evaluate_rules", _boom)
    resp = await admin_client.post("/investigations", json={"capture_id": analysis["capture_id"]})
    assert resp.status_code == 201, resp.text
    inv = resp.json()
    assert inv["status"] == "failed"
    assert "synthetic rule failure" in inv["error_message"]
    assert inv["findings"] == []
    assert [e["status"] for e in inv["events"]] == [
        "created",
        "collecting_evidence",
        "analyzing",
        "failed",
    ]
    assert inv["events"][-1]["message"].startswith("Investigation failed:")

    persisted = await admin_client.get(f"/investigations/{inv['id']}")
    assert persisted.status_code == 200
    assert persisted.json()["status"] == "failed"
    assert persisted.json()["error_message"] == inv["error_message"]
