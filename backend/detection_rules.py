"""Deterministic, explainable detection rules for the investigation engine (Phase 2C.1).

Rules inspect evidence snapshots built from stored NETSCOPE records only. They
never invent data, never call external services, never execute network actions,
and never label an observation as an attack without stating the limitations.
New rules can be added by subclassing DetectionRule and calling register_rule().
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, Iterable, List, Optional, Set, Tuple

from capture import HIGH_RISK_PORTS

SEVERITY_LEVELS: Tuple[str, ...] = (
    "INFORMATIONAL",
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
)
SEVERITY_RANK: Dict[str, int] = {name: idx for idx, name in enumerate(SEVERITY_LEVELS)}

MAX_EVIDENCE_REFS_PER_FINDING = 50

TCP_FLAG_SYN = 0x02
TCP_FLAG_RST = 0x04
TCP_FLAG_ACK = 0x10

HISTORICAL_RULE_ID = "NS-R201"

# Stored capture-summary findings map to the packet rule that reproduces them.
HISTORICAL_RULE_PREFIXES: Tuple[Tuple[str, str], ...] = (
    ("Multi-Port TCP SYN Probing Detected", "NS-R001"),
    ("Traffic to High-Risk Port", "NS-R002"),
    ("Elevated Unpaired TCP SYN Volume", "NS-R003"),
    ("Elevated TCP RST Rate", "NS-R004"),
    ("Unencrypted HTTP Traffic Observed", "NS-R005"),
    ("Unusually Long DNS Query Name", "NS-R006"),
)


def historical_target_rule(title: str) -> Optional[str]:
    clean = (title or "").strip()
    for prefix, rule_id in HISTORICAL_RULE_PREFIXES:
        if clean.startswith(prefix):
            return rule_id
    return None


@dataclass
class PacketRecord:
    evidence_id: str
    frame_number: int
    timestamp: float
    protocol: str
    source_ip: str
    source_port: Optional[int]
    dest_ip: str
    dest_port: Optional[int]
    length: int
    tcp_flags: int
    info: str
    dns_query: Optional[str] = None
    http_method: Optional[str] = None
    http_host: Optional[str] = None
    http_uri: Optional[str] = None


@dataclass
class ScanResultRecord:
    evidence_id: str
    result_id: int
    ip_address: str
    port: int
    protocol: str
    state: str
    service: str
    banner: Optional[str]
    scanned_at: Optional[datetime]


@dataclass
class HistoricalFindingRecord:
    evidence_id: str
    index: int
    title: str
    severity: str
    category: str
    description: str
    source_ip: Optional[str]
    dest_ip: Optional[str]
    dest_port: Optional[int]
    packet_count: int


@dataclass
class RuleContext:
    investigation_id: str
    capture_id: Optional[str]
    capture_evidence_id: Optional[str]
    capture_start_time: Optional[datetime]
    packets: List[PacketRecord]
    scan_id: Optional[str]
    scan_evidence_id: Optional[str]
    scan_status: Optional[str]
    scan_results: List[ScanResultRecord]
    historical_findings: List[HistoricalFindingRecord]
    packets_analyzed: int
    packets_total: int
    limitations: List[str] = field(default_factory=list)


@dataclass
class RuleFinding:
    rule_id: str
    title: str
    description: str
    severity: str
    supporting_evidence_ids: List[str]
    detection_method: str
    occurred_at: Optional[datetime]
    confidence: str
    limitations: str
    recommended_action: str


def _cap_refs(ids: Iterable[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for item in ids:
        if not item or item in seen:
            continue
        seen.add(item)
        out.append(item)
        if len(out) >= MAX_EVIDENCE_REFS_PER_FINDING:
            break
    return out


def _packet_occurred_at(ctx: RuleContext, timestamp: Optional[float]) -> Optional[datetime]:
    if ctx.capture_start_time is None or timestamp is None:
        return None
    try:
        offset = max(0.0, float(timestamp))
    except (TypeError, ValueError):
        return None
    return ctx.capture_start_time + timedelta(seconds=offset)


def _capture_refs(ctx: RuleContext, packets: Iterable[PacketRecord]) -> List[str]:
    refs: List[str] = []
    if ctx.capture_evidence_id:
        refs.append(ctx.capture_evidence_id)
    refs.extend(p.evidence_id for p in packets)
    return _cap_refs(refs)


def _is_syn_only(pkt: PacketRecord) -> bool:
    return bool(pkt.tcp_flags & TCP_FLAG_SYN) and not bool(pkt.tcp_flags & TCP_FLAG_ACK)


class DetectionRule:
    rule_id: str = "NS-BASE"
    name: str = "Base detection rule"
    description: str = ""

    def evaluate(self, ctx: RuleContext) -> List[RuleFinding]:  # pragma: no cover - interface
        raise NotImplementedError


RULES: List[DetectionRule] = []


def register_rule(rule: DetectionRule) -> DetectionRule:
    if any(existing.rule_id == rule.rule_id for existing in RULES):
        raise ValueError(f"Detection rule '{rule.rule_id}' is already registered")
    RULES.append(rule)
    return rule


class PortScanPatternRule(DetectionRule):
    rule_id = "NS-R001"
    name = "Multi-port TCP SYN probing pattern"
    description = "Detects one source sending SYN-only probes to many distinct destination ports."

    def evaluate(self, ctx: RuleContext) -> List[RuleFinding]:
        ports_by_src: Dict[str, Set[int]] = defaultdict(set)
        packets_by_src: Dict[str, List[PacketRecord]] = defaultdict(list)

        for pkt in ctx.packets:
            if pkt.dest_port is None or not pkt.source_ip or pkt.source_ip == "-":
                continue
            if not _is_syn_only(pkt):
                continue
            ports_by_src[pkt.source_ip].add(pkt.dest_port)
            packets_by_src[pkt.source_ip].append(pkt)

        findings: List[RuleFinding] = []
        for src in sorted(ports_by_src, key=lambda ip: (-len(ports_by_src[ip]), ip)):
            ports = sorted(ports_by_src[src])
            if len(ports) < 5:
                continue
            probes = sorted(packets_by_src[src], key=lambda p: p.frame_number)
            severity = "HIGH" if len(ports) >= 8 else "MEDIUM"
            sample = ", ".join(str(p) for p in ports[:12])
            if len(ports) > 12:
                sample += f" (+{len(ports) - 12} more)"
            findings.append(
                RuleFinding(
                    rule_id=self.rule_id,
                    title="Multi-Port TCP SYN Probing Pattern",
                    description=(
                        f"Source host {src} sent {len(probes)} TCP SYN-only packet(s) to "
                        f"{len(ports)} distinct destination ports ({sample}) within the "
                        f"{ctx.packets_analyzed} analyzed packet(s)."
                    ),
                    severity=severity,
                    supporting_evidence_ids=_capture_refs(ctx, probes),
                    detection_method="heuristic_packet_rule: tcp SYN-only packets grouped by source, >=5 distinct destination ports",
                    occurred_at=_packet_occurred_at(ctx, probes[0].timestamp) if probes else None,
                    confidence="Medium - deterministic threshold on observed packet metadata",
                    limitations=(
                        "Heuristic threshold based on SYN-only packets in the analyzed subset of the capture. "
                        "Authorized vulnerability scanners, load balancers, NAT gateways or monitoring probes "
                        "can produce the same pattern. This observation does not prove malicious intent."
                    ),
                    recommended_action=(
                        "Confirm whether the source is an authorized scanner or asset. If not, review firewall "
                        "logs, block the source if appropriate, and disable services that do not need to be reachable."
                    ),
                )
            )
        return findings


class HighRiskPortTrafficRule(DetectionRule):
    rule_id = "NS-R002"
    name = "Traffic to high-risk destination ports"
    description = "Reports observed packet traffic to known sensitive or commonly abused service ports."

    def evaluate(self, ctx: RuleContext) -> List[RuleFinding]:
        groups: Dict[Tuple[str, str, int], List[PacketRecord]] = defaultdict(list)
        for pkt in ctx.packets:
            if pkt.dest_port is None or pkt.dest_port not in HIGH_RISK_PORTS:
                continue
            groups[(pkt.source_ip, pkt.dest_ip, pkt.dest_port)].append(pkt)

        findings: List[RuleFinding] = []
        ordered = sorted(groups.items(), key=lambda item: (item[0][2], item[0][0], item[0][1]))
        for (src, dst, dport), pkts in ordered:
            label, severity = HIGH_RISK_PORTS[dport]
            packets = sorted(pkts, key=lambda p: p.frame_number)
            findings.append(
                RuleFinding(
                    rule_id=self.rule_id,
                    title=f"Traffic to High-Risk Port {dport} ({label})",
                    description=(
                        f"Observed {len(packets)} packet(s) from {src} to {dst} targeting destination port "
                        f"{dport} ({label}) in the analyzed capture records."
                    ),
                    severity=severity,
                    supporting_evidence_ids=_capture_refs(ctx, packets[:25]),
                    detection_method=f"packet-field rule: destination port {dport} matched configured high-risk port list",
                    occurred_at=_packet_occurred_at(ctx, packets[0].timestamp) if packets else None,
                    confidence="Medium - port-number indicator only",
                    limitations=(
                        "The port mapping is based on destination port number only and is not proof of the "
                        "application, compromise or malicious use. Sensitive services are often used legitimately "
                        "for administration or backup. Capture metadata may not include payload details."
                    ),
                    recommended_action=(
                        "Verify that the service on this port is expected and authorized. Restrict access to trusted "
                        "management hosts, require encryption and strong authentication, or disable the service."
                    ),
                )
            )
        return findings


class SynVolumeAnomalyRule(DetectionRule):
    rule_id = "NS-R003"
    name = "Elevated unpaired TCP SYN volume"
    description = "Detects many SYN packets with few SYN-ACK responses in the analyzed packets."

    def evaluate(self, ctx: RuleContext) -> List[RuleFinding]:
        syn_packets = [p for p in ctx.packets if p.tcp_flags & TCP_FLAG_SYN and not p.tcp_flags & TCP_FLAG_ACK]
        syn_ack_count = sum(
            1 for p in ctx.packets if (p.tcp_flags & TCP_FLAG_SYN) and (p.tcp_flags & TCP_FLAG_ACK)
        )
        if len(syn_packets) < 25 or len(syn_packets) <= max(10, syn_ack_count * 4):
            return []
        severity = "CRITICAL" if len(syn_packets) >= 100 else "HIGH"
        ordered = sorted(syn_packets, key=lambda p: p.frame_number)
        return [
            RuleFinding(
                rule_id=self.rule_id,
                title="Elevated Unpaired TCP SYN Volume",
                description=(
                    f"Observed {len(syn_packets)} TCP SYN packet(s) against {syn_ack_count} SYN-ACK "
                    f"response(s) in the analyzed packet subset."
                ),
                severity=severity,
                supporting_evidence_ids=_capture_refs(ctx, ordered),
                detection_method="heuristic_packet_rule: SYN count >=25 and SYN count > max(10, SYN-ACK count * 4)",
                occurred_at=_packet_occurred_at(ctx, ordered[0].timestamp) if ordered else None,
                confidence="Medium - aggregate packet-flag heuristic",
                limitations=(
                    "Counts are limited to the analyzed subset of stored packets and to traffic visible in this "
                    "capture point. Bursty connection attempts, SYN retransmissions, unreachable hosts or capture "
                    "packet loss can create the same ratio. This does not by itself confirm a SYN flood attack."
                ),
                recommended_action=(
                    "Check whether the destination is under heavy legitimate load or experiencing reachability "
                    "problems. Review firewall and server logs, enable SYN flood protections if needed, and verify "
                    "the capture covers both directions of the traffic."
                ),
            )
        ]


class TcpResetRateRule(DetectionRule):
    rule_id = "NS-R004"
    name = "Elevated TCP RST rate"
    description = "Detects a high proportion of TCP reset packets in the analyzed packets."

    def evaluate(self, ctx: RuleContext) -> List[RuleFinding]:
        tcp_packets = [p for p in ctx.packets if p.tcp_flags]
        rst_packets = [p for p in ctx.packets if p.tcp_flags & TCP_FLAG_RST]
        if len(tcp_packets) < 10 or len(rst_packets) < 5:
            return []
        if (len(rst_packets) / len(tcp_packets)) <= 0.25:
            return []
        ordered = sorted(rst_packets, key=lambda p: p.frame_number)
        return [
            RuleFinding(
                rule_id=self.rule_id,
                title="Elevated TCP RST Rate",
                description=(
                    f"{len(rst_packets)} of {len(tcp_packets)} analyzed TCP packet(s) carried the RST flag "
                    f"({(len(rst_packets) / len(tcp_packets)) * 100:.1f}%)."
                ),
                severity="MEDIUM",
                supporting_evidence_ids=_capture_refs(ctx, ordered),
                detection_method="heuristic_packet_rule: TCP RST count >=5 and RST/total TCP > 0.25 among >=10 TCP packets",
                occurred_at=_packet_occurred_at(ctx, ordered[0].timestamp) if ordered else None,
                confidence="Medium - aggregate TCP flag heuristic",
                limitations=(
                    "TCP resets can come from closed ports, firewall rejection, service restarts or normal "
                    "connection teardown. The ratio is computed only over the analyzed packet subset and does not "
                    "identify the responsible host by itself."
                ),
                recommended_action=(
                    "Inspect the reset source and destination hosts, verify which services are expected to be "
                    "reachable, and review firewall or application logs before taking action."
                ),
            )
        ]


class CleartextHttpTrafficRule(DetectionRule):
    rule_id = "NS-R005"
    name = "Cleartext HTTP requests observed"
    description = "Reports unencrypted HTTP requests seen in the analyzed capture records."

    def evaluate(self, ctx: RuleContext) -> List[RuleFinding]:
        http_packets = [p for p in ctx.packets if p.http_method]
        if not http_packets:
            return []
        ordered = sorted(http_packets, key=lambda p: p.frame_number)
        methods = Counter((p.http_method or "").upper() for p in ordered)
        method_text = ", ".join(f"{name}: {count}" for name, count in sorted(methods.items()))
        return [
            RuleFinding(
                rule_id=self.rule_id,
                title="Unencrypted HTTP Traffic Observed",
                description=(
                    f"Detected {len(ordered)} cleartext HTTP request(s) in the analyzed packet subset "
                    f"(methods: {method_text})."
                ),
                severity="LOW",
                supporting_evidence_ids=_capture_refs(ctx, ordered[:20]),
                detection_method="packet-field rule: HTTP request method parsed by the capture parser",
                occurred_at=_packet_occurred_at(ctx, ordered[0].timestamp) if ordered else None,
                confidence="High - direct HTTP request field observation",
                limitations=(
                    "Cleartext HTTP is a visibility and confidentiality observation, not evidence of compromise. "
                    "Many internal or public web services still use HTTP. Only requests recognized by the capture "
                    "parser are counted."
                ),
                recommended_action=(
                    "Prefer HTTPS/TLS for services that handle credentials or sensitive data, and review whether "
                    "the observed cleartext endpoints are intentional."
                ),
            )
        ]


class LongDnsQueryRule(DetectionRule):
    rule_id = "NS-R006"
    name = "Unusually long DNS query names"
    description = "Reports DNS query names longer than 60 characters."

    def evaluate(self, ctx: RuleContext) -> List[RuleFinding]:
        groups: Dict[str, List[PacketRecord]] = defaultdict(list)
        for pkt in ctx.packets:
            if pkt.dns_query and len(pkt.dns_query) > 60:
                groups[pkt.dns_query].append(pkt)

        findings: List[RuleFinding] = []
        for domain in sorted(groups):
            packets = sorted(groups[domain], key=lambda p: p.frame_number)
            short = domain[:80] + ("..." if len(domain) > 80 else "")
            findings.append(
                RuleFinding(
                    rule_id=self.rule_id,
                    title="Unusually Long DNS Query Name",
                    description=(
                        f"DNS query name '{short}' is {len(domain)} characters long and appeared in "
                        f"{len(packets)} analyzed packet(s)."
                    ),
                    severity="MEDIUM",
                    supporting_evidence_ids=_capture_refs(ctx, packets[:25]),
                    detection_method="heuristic_packet_rule: parsed DNS query name length > 60 characters",
                    occurred_at=_packet_occurred_at(ctx, packets[0].timestamp) if packets else None,
                    confidence="Low - length-based indicator",
                    limitations=(
                        "Long DNS names are common in content delivery networks, tracking, encoded labels or "
                        "legitimate subdomains. Name length alone does not confirm DNS tunneling or malicious use."
                    ),
                    recommended_action=(
                        "Check whether the domain is expected in your environment, inspect DNS logs for the "
                        "resolving host, and review DNS filtering policy if the domain is not recognized."
                    ),
                )
            )
        return findings


class RepeatedConnectionAttemptsRule(DetectionRule):
    rule_id = "NS-R007"
    name = "Repeated TCP connection attempts to one destination"
    description = "Reports repeated SYN-only connection attempts to the same host and port."

    def evaluate(self, ctx: RuleContext) -> List[RuleFinding]:
        groups: Dict[Tuple[str, str, int], List[PacketRecord]] = defaultdict(list)
        for pkt in ctx.packets:
            if pkt.dest_port is None:
                continue
            if not _is_syn_only(pkt):
                continue
            groups[(pkt.source_ip, pkt.dest_ip, pkt.dest_port)].append(pkt)

        findings: List[RuleFinding] = []
        for (src, dst, dport), pkts in sorted(
            groups.items(), key=lambda item: (-len(item[1]), item[0][0], item[0][1], item[0][2])
        ):
            if len(pkts) < 10:
                continue
            packets = sorted(pkts, key=lambda p: p.frame_number)
            findings.append(
                RuleFinding(
                    rule_id=self.rule_id,
                    title="Repeated TCP Connection Attempts to a Single Destination",
                    description=(
                        f"Source {src} sent {len(packets)} TCP SYN-only connection attempt(s) to "
                        f"{dst}:{dport} within the analyzed packet subset."
                    ),
                    severity="LOW",
                    supporting_evidence_ids=_capture_refs(ctx, packets[:30]),
                    detection_method="heuristic_packet_rule: >=10 SYN-only packets for the same source, destination and port",
                    occurred_at=_packet_occurred_at(ctx, packets[0].timestamp) if packets else None,
                    confidence="Medium - deterministic count on observed packets",
                    limitations=(
                        "Repeated attempts can be normal application retries, health checks, reconnection loops "
                        "or SYN retransmissions after packet loss. This pattern is not proof of brute force or "
                        "malicious activity."
                    ),
                    recommended_action=(
                        "Identify the application or host making the attempts, confirm whether retries are "
                        "expected, and investigate the destination service if the volume is unexplained."
                    ),
                )
            )
        return findings


class CaptureScanPortCorrelationRule(DetectionRule):
    rule_id = "NS-R008"
    name = "Capture and scanner high-risk port correlation"
    description = "Correlates observed capture traffic to high-risk ports with open scanner results for the same host and port."

    def evaluate(self, ctx: RuleContext) -> List[RuleFinding]:
        if not (
            ctx.capture_evidence_id
            and ctx.capture_id
            and ctx.scan_id
            and ctx.scan_evidence_id
            and ctx.scan_status == "completed"
        ):
            return []

        open_results: Dict[Tuple[str, int], ScanResultRecord] = {}
        for result in ctx.scan_results:
            if result.state == "open":
                open_results[(result.ip_address, result.port)] = result

        groups: Dict[Tuple[str, int], List[PacketRecord]] = defaultdict(list)
        for pkt in ctx.packets:
            if pkt.dest_port is None or pkt.dest_port not in HIGH_RISK_PORTS:
                continue
            key = (pkt.dest_ip, pkt.dest_port)
            if key in open_results:
                groups[key].append(pkt)

        findings: List[RuleFinding] = []
        for (host, port), pkts in sorted(groups.items(), key=lambda item: (item[0][0], item[0][1])):
            result = open_results[(host, port)]
            label, severity = HIGH_RISK_PORTS[port]
            packets = sorted(pkts, key=lambda p: p.frame_number)
            refs = [
                ctx.capture_evidence_id,
                ctx.scan_evidence_id,
                result.evidence_id,
            ] + [p.evidence_id for p in packets[:20]]
            findings.append(
                RuleFinding(
                    rule_id=self.rule_id,
                    title=f"Observed High-Risk Port Traffic Matches Scanner Open Port {port} on {host}",
                    description=(
                        f"The capture records {len(packets)} packet(s) to {host}:{port} ({label}), and scan job "
                        f"{ctx.scan_id} recorded the same host and port as open (service: {result.service})."
                    ),
                    severity=severity,
                    supporting_evidence_ids=_cap_refs(refs),
                    detection_method="cross-source correlation: capture destination IP/port intersection with completed scanner open results and high-risk port list",
                    occurred_at=_packet_occurred_at(ctx, packets[0].timestamp) if packets else None,
                    confidence="Medium - IP/port intersection across two stored sources",
                    limitations=(
                        "Correlation is by host IP and port only and may be affected by NAT, DHCP address reuse "
                        "or different capture/scan times. The scanner confirms TCP reachability only and does not "
                        "test authentication or exploitation. This does not prove compromise."
                    ),
                    recommended_action=(
                        "Verify that the service is expected on this host, restrict access to authorized sources, "
                        "and review service configuration and logs for unauthorized use."
                    ),
                )
            )
        return findings


class ScannerHighRiskPortRule(DetectionRule):
    rule_id = "NS-R101"
    name = "Scanner open high-risk port observation"
    description = "Reports open high-risk ports recorded by a completed NETSCOPE scan job."

    def evaluate(self, ctx: RuleContext) -> List[RuleFinding]:
        if ctx.scan_status != "completed" or not ctx.scan_evidence_id or not ctx.scan_id:
            return []
        findings: List[RuleFinding] = []
        for result in sorted(ctx.scan_results, key=lambda r: (r.ip_address, r.port, r.result_id)):
            if result.state != "open" or result.port not in HIGH_RISK_PORTS:
                continue
            label, severity = HIGH_RISK_PORTS[result.port]
            findings.append(
                RuleFinding(
                    rule_id=self.rule_id,
                    title=f"Open High-Risk Port {result.port} Observed by Scanner ({label})",
                    description=(
                        f"Scan job {ctx.scan_id} recorded TCP port {result.port} as open on host "
                        f"{result.ip_address} (service: {result.service})."
                    ),
                    severity=severity,
                    supporting_evidence_ids=_cap_refs([ctx.scan_evidence_id, result.evidence_id]),
                    detection_method=f"scanner-result rule: open result for destination port {result.port} in configured high-risk port list",
                    occurred_at=result.scanned_at,
                    confidence="High - direct scanner reachability record",
                    limitations=(
                        "A scanner result confirms TCP reachability at scan time only. It does not test "
                        "authentication, configuration or vulnerabilities, and exposed services can be intentional. "
                        "Service labels and banners are approximate."
                    ),
                    recommended_action=(
                        "Confirm that the exposed service is expected and authorized. Restrict access with firewall "
                        "rules or network segmentation, or disable the service if it is not needed."
                    ),
                )
            )
        return findings


class ScannerMultipleOpenPortsRule(DetectionRule):
    rule_id = "NS-R102"
    name = "Scanner multiple open ports observation"
    description = "Reports hosts with many open ports recorded by a completed NETSCOPE scan job."

    def evaluate(self, ctx: RuleContext) -> List[RuleFinding]:
        if ctx.scan_status != "completed" or not ctx.scan_evidence_id or not ctx.scan_id:
            return []
        by_host: Dict[str, List[ScanResultRecord]] = defaultdict(list)
        for result in ctx.scan_results:
            if result.state == "open":
                by_host[result.ip_address].append(result)

        findings: List[RuleFinding] = []
        for host in sorted(by_host):
            results = sorted(by_host[host], key=lambda r: (r.port, r.result_id))
            ports = sorted({r.port for r in results})
            if len(ports) < 8:
                continue
            sample = ", ".join(str(p) for p in ports[:15])
            if len(ports) > 15:
                sample += f" (+{len(ports) - 15} more)"
            refs = [ctx.scan_evidence_id] + [r.evidence_id for r in results]
            findings.append(
                RuleFinding(
                    rule_id=self.rule_id,
                    title="Multiple Open TCP Ports Observed by Scanner",
                    description=(
                        f"Scan job {ctx.scan_id} recorded {len(ports)} open TCP port(s) on host {host} "
                        f"({sample})."
                    ),
                    severity="LOW",
                    supporting_evidence_ids=_cap_refs(refs),
                    detection_method="scanner-result rule: >=8 distinct open ports on one host in a completed scan job",
                    occurred_at=min((r.scanned_at for r in results if r.scanned_at), default=None),
                    confidence="High - direct scanner result count",
                    limitations=(
                        "This is an exposure inventory observation, not a compromise indicator. Only the ports "
                        "probed by the scan job are represented, and many open ports can be normal for servers, "
                        "containers or development machines."
                    ),
                    recommended_action=(
                        "Review the exposed services against the host's role, close or firewall ports that are not "
                        "required, and verify service configurations."
                    ),
                )
            )
        return findings


class HistoricalCaptureFindingRule(DetectionRule):
    rule_id = HISTORICAL_RULE_ID
    name = "Historical capture analysis finding fallback"
    description = "Surfaces stored capture-analysis findings that packet rules did not reproduce in this run."

    def evaluate(self, ctx: RuleContext) -> List[RuleFinding]:
        findings: List[RuleFinding] = []
        for hist in ctx.historical_findings:
            severity = hist.severity if hist.severity in SEVERITY_LEVELS else "INFORMATIONAL"
            refs: List[str] = []
            if ctx.capture_evidence_id:
                refs.append(ctx.capture_evidence_id)
            refs.append(hist.evidence_id)
            findings.append(
                RuleFinding(
                    rule_id=self.rule_id,
                    title=hist.title,
                    description=(
                        f"{hist.description} (Loaded from the stored capture analysis summary; "
                        f"category: {hist.category}.)"
                    ),
                    severity=severity,
                    supporting_evidence_ids=_cap_refs(refs),
                    detection_method="historical_capture_summary: finding stored with the capture record",
                    occurred_at=None,
                    confidence="Medium - previously stored deterministic capture analysis",
                    limitations=(
                        "This finding comes from the capture analysis summary stored when the capture was "
                        "processed. Its source packets were not re-evaluated in this investigation, for example "
                        "because the capture exceeded the packet analysis cap. Review the original capture to "
                        "confirm the observation."
                    ),
                    recommended_action=(
                        "Review the original capture and corresponding packet records in NETSCOPE to confirm "
                        "the observation and apply controls appropriate to your environment."
                    ),
                )
            )
        return findings


# Registration order is also the deterministic ordering tie-breaker.
register_rule(PortScanPatternRule())
register_rule(HighRiskPortTrafficRule())
register_rule(SynVolumeAnomalyRule())
register_rule(TcpResetRateRule())
register_rule(CleartextHttpTrafficRule())
register_rule(LongDnsQueryRule())
register_rule(RepeatedConnectionAttemptsRule())
register_rule(CaptureScanPortCorrelationRule())
register_rule(ScannerHighRiskPortRule())
register_rule(ScannerMultipleOpenPortsRule())
register_rule(HistoricalCaptureFindingRule())

RULE_ORDER: Dict[str, int] = {rule.rule_id: idx for idx, rule in enumerate(RULES)}


def evaluate_rules(ctx: RuleContext) -> List[RuleFinding]:
    """Run every registered rule against one evidence context."""
    findings: List[RuleFinding] = []
    for rule in RULES:
        findings.extend(rule.evaluate(ctx))
    return findings
