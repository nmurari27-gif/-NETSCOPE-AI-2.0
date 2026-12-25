"""Unit tests for the deterministic detection rules and historical correlation (Phase 2C.1).

Synthetic packet and scan snapshots are used so each rule's thresholds,
evidence references and stated limitations can be verified independently of
the HTTP layer. Passing these tests verifies implementation behaviour, not
real-world detection accuracy.
"""

from datetime import datetime, timedelta, timezone

from detection_rules import (
    HistoricalFindingRecord,
    PacketRecord,
    RuleContext,
    RuleFinding,
    ScanResultRecord,
    evaluate_rules,
)
from investigation_engine import _merge_historical_findings

BASE_TIME = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def _pkt(
    frame: int,
    *,
    src: str = "10.0.0.5",
    dst: str = "10.0.0.9",
    sport: int = 40000,
    dport: int = 80,
    flags: int = 0x02,
    protocol: str = "TCP",
    info: str = "",
    dns_query: str | None = None,
    http_method: str | None = None,
    http_host: str | None = None,
    http_uri: str | None = None,
    timestamp: float | None = None,
) -> PacketRecord:
    return PacketRecord(
        evidence_id=f"packet:cap1:{frame}",
        frame_number=frame,
        timestamp=float(frame) if timestamp is None else timestamp,
        protocol=protocol,
        source_ip=src,
        source_port=sport,
        dest_ip=dst,
        dest_port=dport,
        length=64,
        tcp_flags=flags,
        info=info or f"{sport} -> {dport}",
        dns_query=dns_query,
        http_method=http_method,
        http_host=http_host,
        http_uri=http_uri,
    )


def _scan_result(idx: int, port: int, *, ip: str = "10.0.0.9", state: str = "open") -> ScanResultRecord:
    return ScanResultRecord(
        evidence_id=f"scan_result:{idx}",
        result_id=idx,
        ip_address=ip,
        port=port,
        protocol="tcp",
        state=state,
        service="synthetic",
        banner=None,
        scanned_at=BASE_TIME,
    )


def _ctx(packets=(), **kwargs) -> RuleContext:
    packet_list = list(packets)
    defaults = dict(
        investigation_id="inv1",
        capture_id="cap1",
        capture_evidence_id="capture:cap1",
        capture_start_time=BASE_TIME,
        packets=packet_list,
        scan_id=None,
        scan_evidence_id=None,
        scan_status=None,
        scan_results=[],
        historical_findings=[],
        packets_analyzed=len(packet_list),
        packets_total=len(packet_list),
        limitations=[],
    )
    defaults.update(kwargs)
    return RuleContext(**defaults)


def _by_rule(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


def test_empty_context_produces_no_findings():
    ctx = _ctx(
        capture_id=None,
        capture_evidence_id=None,
        capture_start_time=None,
        limitations=["No packet capture was selected for this investigation."],
    )
    assert evaluate_rules(ctx) == []


def test_port_scan_rule_threshold_severity_and_evidence_refs():
    medium_packets = [_pkt(i, dport=1000 + i, flags=0x02) for i in range(1, 7)]
    findings = _by_rule(evaluate_rules(_ctx(medium_packets)), "NS-R001")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "MEDIUM"
    assert finding.supporting_evidence_ids[0] == "capture:cap1"
    assert len(finding.supporting_evidence_ids) == 7
    assert finding.occurred_at == BASE_TIME + timedelta(seconds=1)
    assert "does not prove malicious intent" in finding.limitations
    assert finding.detection_method and finding.recommended_action and finding.confidence

    below_threshold = [_pkt(i, dport=1000 + i, flags=0x02) for i in range(1, 5)]
    assert _by_rule(evaluate_rules(_ctx(below_threshold)), "NS-R001") == []

    high_packets = [_pkt(i, dport=1000 + i, flags=0x02) for i in range(1, 10)]
    high = _by_rule(evaluate_rules(_ctx(high_packets)), "NS-R001")
    assert high and high[0].severity == "HIGH"


def test_high_risk_port_repeated_http_and_long_dns_rules():
    packets = [
        _pkt(1, src="10.0.0.5", dst="10.0.0.9", dport=23, flags=0x02),
        *[_pkt(10 + i, src="10.0.0.6", dst="10.0.0.20", dport=8080, flags=0x02) for i in range(10)],
        _pkt(
            30,
            src="10.0.0.7",
            dst="10.0.0.30",
            dport=80,
            flags=0x18,
            protocol="HTTP",
            http_method="GET",
            http_host="example.test",
            http_uri="/index.html",
        ),
        _pkt(
            31,
            src="10.0.0.8",
            dst="10.0.0.53",
            sport=51000,
            dport=53,
            flags=0,
            protocol="DNS",
            dns_query="a" * 50 + ".example.com",
        ),
    ]
    findings = evaluate_rules(_ctx(packets))

    high_risk = _by_rule(findings, "NS-R002")
    assert len(high_risk) == 1
    assert high_risk[0].severity == "HIGH"
    assert "Traffic to High-Risk Port 23" in high_risk[0].title
    assert "packet:cap1:1" in high_risk[0].supporting_evidence_ids
    assert "not proof" in high_risk[0].limitations

    repeated = _by_rule(findings, "NS-R007")
    assert len(repeated) == 1
    assert repeated[0].severity == "LOW"
    assert repeated[0].occurred_at == BASE_TIME + timedelta(seconds=10)
    assert "packet:cap1:10" in repeated[0].supporting_evidence_ids

    http = _by_rule(findings, "NS-R005")
    assert len(http) == 1
    assert http[0].severity == "LOW"
    assert "GET: 1" in http[0].description
    assert "packet:cap1:30" in http[0].supporting_evidence_ids

    dns = _by_rule(findings, "NS-R006")
    assert len(dns) == 1
    assert dns[0].severity == "MEDIUM"
    assert "62" in dns[0].description
    assert "not confirm DNS tunneling" in dns[0].limitations
    assert "packet:cap1:31" in dns[0].supporting_evidence_ids

    # Separate sources mean no multi-port probe finding is produced.
    assert _by_rule(findings, "NS-R001") == []


def test_syn_volume_rule_thresholds_and_limitations():
    low_volume = [_pkt(i, src="10.0.0.8", dst="10.0.0.9", dport=2000 + i, flags=0x02) for i in range(1, 25)]
    assert _by_rule(evaluate_rules(_ctx(low_volume)), "NS-R003") == []

    high_volume = [_pkt(i, src="10.0.0.8", dst="10.0.0.9", dport=2000 + i, flags=0x02) for i in range(1, 31)]
    findings = _by_rule(evaluate_rules(_ctx(high_volume)), "NS-R003")
    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert "does not by itself confirm a SYN flood" in findings[0].limitations

    critical_volume = [_pkt(i, src="10.0.0.8", dst="10.0.0.9", dport=2000 + i, flags=0x02) for i in range(1, 101)]
    findings = _by_rule(evaluate_rules(_ctx(critical_volume)), "NS-R003")
    assert findings and findings[0].severity == "CRITICAL"


def test_tcp_reset_rate_rule_thresholds():
    too_few_resets = [_pkt(i, flags=0x04) for i in range(1, 5)] + [_pkt(i, flags=0x10) for i in range(5, 11)]
    assert _by_rule(evaluate_rules(_ctx(too_few_resets)), "NS-R004") == []

    packets = [_pkt(i, flags=0x04) for i in range(1, 6)] + [_pkt(i, flags=0x10) for i in range(6, 13)]
    findings = _by_rule(evaluate_rules(_ctx(packets)), "NS-R004")
    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert len(findings[0].supporting_evidence_ids) == 6  # capture + 5 RST packets
    assert "TCP resets can come from closed ports" in findings[0].limitations


def test_scanner_rules_only_emit_for_completed_scan():
    results = [
        _scan_result(1, 23),
        _scan_result(2, 80),
        _scan_result(3, 443),
        _scan_result(4, 8000),
        _scan_result(5, 8080),
        _scan_result(6, 8443),
        _scan_result(7, 8888),
        _scan_result(8, 3306),
    ]
    completed = _ctx(
        scan_id="scan1",
        scan_evidence_id="scan:scan1",
        scan_status="completed",
        scan_results=results,
    )
    findings = evaluate_rules(completed)

    high_risk = _by_rule(findings, "NS-R101")
    assert len(high_risk) == 1
    assert high_risk[0].supporting_evidence_ids == ["scan:scan1", "scan_result:1"]
    assert high_risk[0].severity == "HIGH"
    assert "reachability" in high_risk[0].limitations

    multiple = _by_rule(findings, "NS-R102")
    assert len(multiple) == 1
    assert multiple[0].severity == "LOW"
    assert multiple[0].supporting_evidence_ids[0] == "scan:scan1"
    assert len(multiple[0].supporting_evidence_ids) == 9

    pending = _ctx(
        scan_id="scan1",
        scan_evidence_id="scan:scan1",
        scan_status="pending",
        scan_results=results,
    )
    pending_rules = {f.rule_id for f in evaluate_rules(pending)}
    assert "NS-R101" not in pending_rules
    assert "NS-R102" not in pending_rules
    assert "NS-R008" not in pending_rules


def test_capture_scan_correlation_requires_matching_host_port_and_completed_scan():
    packets = [
        _pkt(1, src="10.0.0.5", dst="10.0.0.9", dport=23, flags=0x02),
        _pkt(2, src="10.0.0.5", dst="10.0.0.9", dport=23, flags=0x10),
        _pkt(3, src="10.0.0.5", dst="10.0.0.44", dport=23, flags=0x02),
    ]
    scan_results = [_scan_result(1, 23, ip="10.0.0.9")]
    ctx = _ctx(
        packets,
        scan_id="scan1",
        scan_evidence_id="scan:scan1",
        scan_status="completed",
        scan_results=scan_results,
    )
    findings = _by_rule(evaluate_rules(ctx), "NS-R008")
    assert len(findings) == 1
    finding = findings[0]
    assert "10.0.0.9" in finding.title
    assert "Port 23" in finding.title
    assert "capture:cap1" in finding.supporting_evidence_ids
    assert "scan:scan1" in finding.supporting_evidence_ids
    assert "scan_result:1" in finding.supporting_evidence_ids
    assert "packet:cap1:1" in finding.supporting_evidence_ids
    assert "packet:cap1:3" not in finding.supporting_evidence_ids
    assert "does not prove compromise" in finding.limitations

    mismatched = _ctx(
        packets,
        scan_id="scan1",
        scan_evidence_id="scan:scan1",
        scan_status="completed",
        scan_results=[_scan_result(1, 4444, ip="10.0.0.9")],
    )
    assert _by_rule(evaluate_rules(mismatched), "NS-R008") == []


def test_historical_fallback_is_merged_into_reproduced_rule_finding():
    base = RuleFinding(
        rule_id="NS-R001",
        title="Multi-Port TCP SYN Probing Pattern",
        description="packet-derived",
        severity="HIGH",
        supporting_evidence_ids=["capture:cap1", "packet:cap1:1"],
        detection_method="packet",
        occurred_at=None,
        confidence="Medium",
        limitations="limit",
        recommended_action="act",
    )
    matched_history = RuleFinding(
        rule_id="NS-R201",
        title="Multi-Port TCP SYN Probing Detected",
        description="historical",
        severity="HIGH",
        supporting_evidence_ids=["capture:cap1", "historical_finding:cap1:0"],
        detection_method="historical",
        occurred_at=None,
        confidence="Medium",
        limitations="limit",
        recommended_action="act",
    )
    unmatched_history = RuleFinding(
        rule_id="NS-R201",
        title="Custom Legacy Observation",
        description="historical",
        severity="LOW",
        supporting_evidence_ids=["capture:cap1", "historical_finding:cap1:1"],
        detection_method="historical",
        occurred_at=None,
        confidence="Medium",
        limitations="limit",
        recommended_action="act",
    )
    merged = _merge_historical_findings([base, matched_history, unmatched_history])
    assert len(merged) == 2
    merged_base = next(f for f in merged if f.rule_id == "NS-R001")
    assert merged_base.supporting_evidence_ids[0] == "historical_finding:cap1:0"
    assert "packet:cap1:1" in merged_base.supporting_evidence_ids
    assert any(f.rule_id == "NS-R201" and f.title == "Custom Legacy Observation" for f in merged)


def test_historical_high_risk_port_does_not_merge_into_different_port():
    base = RuleFinding(
        rule_id="NS-R002",
        title="Traffic to High-Risk Port 23 (Telnet (Cleartext Remote Access))",
        description="packet-derived",
        severity="HIGH",
        supporting_evidence_ids=["capture:cap1", "packet:cap1:1"],
        detection_method="packet",
        occurred_at=None,
        confidence="Medium",
        limitations="limit",
        recommended_action="act",
    )
    history = RuleFinding(
        rule_id="NS-R201",
        title="Traffic to High-Risk Port 4444 (Metasploit / Reverse Shell Default Port)",
        description="historical",
        severity="HIGH",
        supporting_evidence_ids=["capture:cap1", "historical_finding:cap1:0"],
        detection_method="historical",
        occurred_at=None,
        confidence="Medium",
        limitations="limit",
        recommended_action="act",
    )
    merged = _merge_historical_findings([base, history])
    assert len(merged) == 2
    assert merged[0].supporting_evidence_ids == ["capture:cap1", "packet:cap1:1"]
    assert any(f.rule_id == "NS-R201" for f in merged)


def test_repeated_attempt_rule_negative_below_threshold():
    packets = [_pkt(i, src="10.0.0.6", dst="10.0.0.20", dport=8080, flags=0x02) for i in range(1, 10)]
    assert _by_rule(evaluate_rules(_ctx(packets)), "NS-R007") == []


def test_benign_datasets_do_not_trigger_rules():
    benign_packets = [
        _pkt(1, dport=443, flags=0x02),
        _pkt(2, src="10.0.0.9", dst="10.0.0.5", sport=443, dport=40000, flags=0x12),
        _pkt(3, dport=443, flags=0x10),
        _pkt(4, dport=80, flags=0x18, protocol="HTTP", http_method=None),
        _pkt(5, src="10.0.0.7", dst="10.0.0.53", sport=51000, dport=53, flags=0, protocol="DNS", dns_query="short.example.com"),
    ]
    assert evaluate_rules(_ctx(benign_packets)) == []

    closed_scan = _ctx(
        scan_id="scan1",
        scan_evidence_id="scan:scan1",
        scan_status="completed",
        scan_results=[
            _scan_result(1, 23, state="closed"),
            _scan_result(2, 4444, state="filtered"),
            _scan_result(3, 80, state="closed"),
        ],
    )
    assert evaluate_rules(closed_scan) == []

    seven_open = _ctx(
        scan_id="scan1",
        scan_evidence_id="scan:scan1",
        scan_status="completed",
        scan_results=[
            _scan_result(idx, port)
            for idx, port in enumerate([80, 443, 8000, 8080, 8443, 8888, 3306], start=1)
        ],
    )
    assert evaluate_rules(seven_open) == []


def test_historical_finding_with_unknown_severity_defaults_to_informational():
    history = HistoricalFindingRecord(
        evidence_id="historical_finding:cap1:0",
        index=0,
        title="Observation Without Known Severity",
        severity="BOGUS",
        category="Synthetic",
        description="Stored observation",
        source_ip=None,
        dest_ip=None,
        dest_port=None,
        packet_count=0,
    )
    findings = _by_rule(evaluate_rules(_ctx(historical_findings=[history])), "NS-R201")
    assert len(findings) == 1
    assert findings[0].severity == "INFORMATIONAL"


def test_historical_rule_alone_emits_fallback_finding_from_stored_summary():
    history = HistoricalFindingRecord(
        evidence_id="historical_finding:cap1:0",
        index=0,
        title="Custom Legacy Observation",
        severity="MEDIUM",
        category="Synthetic",
        description="Stored observation",
        source_ip="10.0.0.1",
        dest_ip="10.0.0.2",
        dest_port=12345,
        packet_count=2,
    )
    findings = _by_rule(evaluate_rules(_ctx(historical_findings=[history])), "NS-R201")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "MEDIUM"
    assert finding.supporting_evidence_ids == ["capture:cap1", "historical_finding:cap1:0"]
    assert "not re-evaluated" in finding.limitations
