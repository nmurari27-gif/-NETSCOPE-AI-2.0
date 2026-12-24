import asyncio
import ipaddress
import json
import math
import os
import re
import shutil
import struct
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from audit import write_audit_log
from auth import get_current_user, limiter, require_admin_user
from config import BASE_DIR, settings
from database import AsyncSessionLocal, get_db
from models import CapturePacket, PacketCapture, User
from schemas import (
    CaptureAnalysisResponse,
    CaptureEngineStatus,
    CaptureFinding,
    CaptureListItem,
    CapturePacketPreview,
    CapturePacketsPageResponse,
    CaptureSeverityLevel,
    ClearCapturesResponse,
    DnsStats,
    DomainCount,
    HttpStats,
    IpCount,
    LiveCaptureStartRequest,
    LiveCaptureStatusResponse,
    NetworkInterfaceInfo,
    ProtocolCount,
    TcpStats,
    UdpStats,
)

router = APIRouter(prefix="/captures", tags=["captures"])

ALLOWED_EXTENSIONS = {".pcap", ".pcapng", ".cap"}
MAX_PREVIEW_PACKETS = 200
MAX_TOP_ITEMS = 25

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000.0),  # LE microsecond
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000.0),  # BE microsecond
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000.0),  # LE nanosecond
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000.0),  # BE nanosecond
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

HIGH_RISK_PORTS: Dict[int, Tuple[str, CaptureSeverityLevel]] = {
    21: ("FTP (Cleartext File Transfer)", "MEDIUM"),
    23: ("Telnet (Cleartext Remote Access)", "HIGH"),
    445: ("SMB / Microsoft-DS", "MEDIUM"),
    1433: ("Microsoft SQL Server", "MEDIUM"),
    3389: ("RDP (Remote Desktop Protocol)", "MEDIUM"),
    4444: ("Metasploit / Reverse Shell Default Port", "HIGH"),
    5900: ("VNC Remote Desktop", "MEDIUM"),
    6379: ("Redis Unauthenticated Service Port", "MEDIUM"),
    27017: ("MongoDB Service Port", "MEDIUM"),
}

WELL_KNOWN_PROTOCOLS: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    443: "TLS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRES",
    8080: "HTTP",
    8443: "TLS",
}

SEVERITY_RANK: Dict[CaptureSeverityLevel, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

HTTP_METHOD_RE = re.compile(rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+([^\s]+)\s+HTTP/", re.ASCII)
HTTP_HOST_RE = re.compile(rb"(?im)^Host:\s*([^\r\n]+)", re.ASCII)


@dataclass
class ParsedPacket:
    frame_number: int
    timestamp: float
    length: int
    protocol: str
    info: str
    src_ip: str = ""
    dst_ip: str = ""
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    ip_proto: Optional[int] = None  # 6=TCP, 17=UDP, 1=ICMP, 58=ICMPv6
    tcp_flags: int = 0
    dns_query: Optional[str] = None
    http_method: Optional[str] = None
    http_host: Optional[str] = None
    http_uri: Optional[str] = None


HTTP_413_TOO_LARGE = getattr(status, "HTTP_413_CONTENT_TOO_LARGE", 413)


def _max_file_bytes() -> int:
    return max(1, settings.CAPTURE_MAX_FILE_SIZE_MB) * 1024 * 1024


def _resolve_tshark_path() -> Optional[str]:
    if settings.TSHARK_PATH:
        configured = Path(settings.TSHARK_PATH.strip())
        if configured.is_absolute() and configured.is_file():
            return str(configured.resolve())
        return None

    # Prefer fixed, trusted absolute installation paths over PATH lookup
    candidates = [
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
        "/usr/bin/tshark",
        "/usr/local/bin/tshark",
    ]
    for candidate in candidates:
        p = Path(candidate)
        if p.is_absolute() and p.is_file():
            return str(p.resolve())

    # Safe PATH scan: skip empty entries, relative entries ('.'), CWD, and app directory
    # to prevent Windows CWD binary planting when NoDefaultCurrentDirectoryInExePath is unset.
    cwd_resolved = Path.cwd().resolve()
    base_resolved = BASE_DIR.resolve()
    exe_names = ("tshark.exe", "tshark") if os.name == "nt" else ("tshark",)
    for raw_dir in os.environ.get("PATH", "").split(os.pathsep):
        raw_dir = raw_dir.strip().strip('"')
        if not raw_dir or raw_dir == ".":
            continue
        dir_path = Path(raw_dir)
        if not dir_path.is_absolute():
            continue
        try:
            dir_resolved = dir_path.resolve()
        except OSError:
            continue
        if dir_resolved in (cwd_resolved, base_resolved):
            continue
        for exe_name in exe_names:
            candidate_path = dir_resolved / exe_name
            if candidate_path.is_file():
                return str(candidate_path)
    return None


def _resolve_sample_capture_path() -> Optional[Path]:
    if settings.SAMPLE_CAPTURE_PATH:
        p = Path(settings.SAMPLE_CAPTURE_PATH)
        if p.is_file():
            return p

    default_sample = BASE_DIR / "samples" / "sample_capture.pcap"
    if default_sample.is_file():
        return default_sample
    return None


async def _get_tshark_version(tshark_path: str) -> Optional[str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            tshark_path,
            "--version",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        first_line = stdout.decode("utf-8", errors="ignore").splitlines()[0].strip()
        return first_line or None
    except Exception:
        return None


def _validate_capture_magic(data: bytes) -> None:
    if len(data) < 24:
        raise ValueError("Capture file is too small or truncated to contain a valid PCAP/PCAPNG header.")
    header4 = data[:4]
    if header4 not in PCAP_MAGICS and header4 != PCAPNG_MAGIC:
        raise ValueError(
            "Invalid capture format. File header does not match PCAP or PCAPNG magic bytes."
        )


def _sanitize_filename(raw_name: Optional[str]) -> str:
    if not raw_name:
        return "capture.pcap"
    base = Path(raw_name.replace("\\", "/")).name.strip()
    return base or "capture.pcap"


def _validate_extension(filename: str) -> str:
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file extension '{ext or 'none'}'. Allowed extensions: .pcap, .pcapng, .cap",
        )
    return ext


def _extract_boundary(content_type: str) -> Optional[bytes]:
    for part in content_type.split(";"):
        part = part.strip()
        if part.lower().startswith("boundary="):
            val = part[9:].strip()
            if len(val) >= 2 and val.startswith('"') and val.endswith('"'):
                val = val[1:-1]
            if val:
                return val.encode("latin-1")
    return None


async def _extract_uploaded_file(request: Request, max_bytes: int) -> Tuple[str, bytes]:
    content_type = request.headers.get("content-type", "")
    if "multipart/form-data" not in content_type.lower():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request must use multipart/form-data encoding.",
        )

    boundary = _extract_boundary(content_type)
    if not boundary:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing multipart boundary in Content-Type header.",
        )

    overhead_allowance = 256 * 1024
    content_length_hdr = request.headers.get("content-length")
    if content_length_hdr:
        try:
            declared_len = int(content_length_hdr)
            if declared_len > max_bytes + overhead_allowance:
                raise HTTPException(
                    status_code=HTTP_413_TOO_LARGE,
                    detail=f"Capture file exceeds maximum allowed size of {settings.CAPTURE_MAX_FILE_SIZE_MB}MB.",
                )
        except ValueError:
            pass

    chunks: List[bytes] = []
    total_read = 0
    hard_limit = max_bytes + overhead_allowance
    async for chunk in request.stream():
        total_read += len(chunk)
        if total_read > hard_limit:
            raise HTTPException(
                status_code=HTTP_413_TOO_LARGE,
                detail=f"Capture file exceeds maximum allowed size of {settings.CAPTURE_MAX_FILE_SIZE_MB}MB.",
            )
        chunks.append(chunk)

    raw_body = b"".join(chunks)
    delimiter = b"--" + boundary
    sections = raw_body.split(delimiter)

    for section in sections:
        if not section or section in (b"--", b"--\r\n", b"\r\n"):
            continue
        if section.startswith(b"--"):
            continue
        if section.startswith(b"\r\n"):
            section = section[2:]
        elif section.startswith(b"\n"):
            section = section[1:]

        header_sep = b"\r\n\r\n"
        sep_idx = section.find(header_sep)
        if sep_idx == -1:
            header_sep = b"\n\n"
            sep_idx = section.find(header_sep)
            if sep_idx == -1:
                continue

        headers_raw = section[:sep_idx].decode("utf-8", errors="ignore")
        payload = section[sep_idx + len(header_sep):]
        if payload.endswith(b"\r\n"):
            payload = payload[:-2]
        elif payload.endswith(b"\n"):
            payload = payload[:-1]

        disp_match = re.search(
            r'Content-Disposition:\s*form-data;\s*([^;\r\n]+(?:;\s*[^;\r\n]+)*)',
            headers_raw,
            re.IGNORECASE,
        )
        if not disp_match:
            continue

        disp_params = disp_match.group(1)
        name_match = re.search(r'\bname="([^"]*)"', disp_params)
        if not name_match or name_match.group(1) != "file":
            continue

        filename_match = re.search(r'\bfilename="([^"]*)"', disp_params)
        raw_filename = filename_match.group(1) if filename_match else ""
        clean_name = _sanitize_filename(raw_filename)
        _validate_extension(clean_name)

        if len(payload) == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded capture file is empty.",
            )
        if len(payload) > max_bytes:
            raise HTTPException(
                status_code=HTTP_413_TOO_LARGE,
                detail=f"Capture file exceeds maximum allowed size of {settings.CAPTURE_MAX_FILE_SIZE_MB}MB.",
            )

        return clean_name, payload

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="No 'file' field found in multipart upload request.",
    )


def _parse_int(val: str) -> Optional[int]:
    val = val.strip()
    if not val:
        return None
    if "," in val:
        val = val.split(",", 1)[0].strip()
    try:
        if val.startswith("0x") or val.startswith("0X"):
            return int(val, 16)
        return int(val)
    except ValueError:
        return None


TSHARK_FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "_ws.col.Protocol",
    "_ws.col.Info",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags",
    "udp.srcport",
    "udp.dstport",
    "dns.qry.name",
    "http.request.method",
    "http.host",
    "http.request.uri",
]


def _parse_tshark_line(line: str, fallback_frame: int = 1) -> Optional[ParsedPacket]:
    if not line.strip():
        return None
    cols = line.split("\t")
    while len(cols) < 18:
        cols.append("")

    frame_num = _parse_int(cols[0]) or fallback_frame
    try:
        ts = float(cols[1].strip()) if cols[1].strip() else 0.0
    except ValueError:
        ts = 0.0

    pkt_len = _parse_int(cols[2]) or 0
    proto = (cols[3].strip() or "UNKNOWN").upper()
    info = cols[4].strip()

    src_ip = (cols[5].strip() or cols[7].strip()).split(",", 1)[0].strip()
    dst_ip = (cols[6].strip() or cols[8].strip()).split(",", 1)[0].strip()

    tcp_sport = _parse_int(cols[9])
    tcp_dport = _parse_int(cols[10])
    tcp_flags = _parse_int(cols[11]) or 0
    udp_sport = _parse_int(cols[12])
    udp_dport = _parse_int(cols[13])

    ip_proto: Optional[int] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None

    if tcp_sport is not None or tcp_dport is not None or cols[11].strip():
        ip_proto = 6
        src_port = tcp_sport
        dst_port = tcp_dport
    elif udp_sport is not None or udp_dport is not None:
        ip_proto = 17
        src_port = udp_sport
        dst_port = udp_dport
    elif "ICMPV6" in proto:
        ip_proto = 58
    elif "ICMP" in proto:
        ip_proto = 1

    dns_query = cols[14].strip().split(",", 1)[0].strip() or None
    http_method = cols[15].strip().split(",", 1)[0].strip().upper() or None
    http_host = cols[16].strip().split(",", 1)[0].strip() or None
    http_uri = cols[17].strip().split(",", 1)[0].strip() or None

    return ParsedPacket(
        frame_number=frame_num,
        timestamp=ts,
        length=pkt_len,
        protocol=proto,
        info=info,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        ip_proto=ip_proto,
        tcp_flags=tcp_flags,
        dns_query=dns_query,
        http_method=http_method,
        http_host=http_host,
        http_uri=http_uri,
    )


def _parse_tshark_output(stdout_text: str) -> List[ParsedPacket]:
    packets: List[ParsedPacket] = []
    for line in stdout_text.splitlines():
        pkt = _parse_tshark_line(line, fallback_frame=len(packets) + 1)
        if pkt is not None:
            packets.append(pkt)
    return packets


async def _run_tshark(tshark_path: str, file_path: Path) -> List[ParsedPacket]:
    cmd = [
        tshark_path,
        "-n",
        "-r",
        str(file_path),
        "-T",
        "fields",
        "-E",
        "separator=/t",
        "-E",
        "occurrence=f",
    ]
    for f_name in TSHARK_FIELDS:
        cmd.extend(["-e", f_name])

    with tempfile.TemporaryDirectory(prefix="netscope_ws_") as ws_cfg_dir:
        env = os.environ.copy()
        env["WIRESHARK_CONFIG_DIR"] = ws_cfg_dir
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(),
                timeout=settings.CAPTURE_ANALYSIS_TIMEOUT_SECONDS,
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            raise TimeoutError(
                f"Capture analysis exceeded {settings.CAPTURE_ANALYSIS_TIMEOUT_SECONDS}s timeout."
            )

        stdout_text = stdout.decode("utf-8", errors="replace")
        stderr_text = stderr.decode("utf-8", errors="replace")
        if proc.returncode != 0 and not stdout_text.strip():
            raise RuntimeError(stderr_text.strip() or f"tshark exited with code {proc.returncode}")

        return _parse_tshark_output(stdout_text)


def _format_tcp_flags(flags: int) -> str:
    names = []
    if flags & 0x02:
        names.append("SYN")
    if flags & 0x10:
        names.append("ACK")
    if flags & 0x04:
        names.append("RST")
    if flags & 0x01:
        names.append("FIN")
    if flags & 0x08:
        names.append("PSH")
    if flags & 0x20:
        names.append("URG")
    return ", ".join(names) if names else "NONE"


def _extract_dns_qname(dns_payload: bytes) -> Optional[str]:
    if len(dns_payload) < 13:
        return None
    flags = struct.unpack("!H", dns_payload[2:4])[0]
    qdcount = struct.unpack("!H", dns_payload[4:6])[0]
    is_response = bool(flags & 0x8000)
    if is_response or qdcount == 0:
        return None

    idx = 12
    labels: List[str] = []
    while idx < len(dns_payload):
        length = dns_payload[idx]
        idx += 1
        if length == 0:
            break
        if (length & 0xC0) == 0xC0 or idx + length > len(dns_payload):
            return None
        labels.append(dns_payload[idx:idx + length].decode("ascii", errors="ignore"))
        idx += length
    domain = ".".join(lbl for lbl in labels if lbl)
    return domain or None


def _dissect_l3_packet(
    frame_number: int,
    timestamp: float,
    link_type: int,
    raw: bytes,
    orig_len: int,
) -> ParsedPacket:
    offset = 0
    ethertype: Optional[int] = None

    if link_type == 1:  # Ethernet
        if len(raw) < 14:
            return ParsedPacket(frame_number, timestamp, orig_len, "ETH", "Truncated Ethernet frame")
        ethertype = struct.unpack("!H", raw[12:14])[0]
        offset = 14
        if ethertype == 0x8100 and len(raw) >= 18:  # 802.1Q VLAN
            ethertype = struct.unpack("!H", raw[16:18])[0]
            offset = 18
    elif link_type == 101:  # Raw IP
        if raw:
            ver = raw[0] >> 4
            ethertype = 0x0800 if ver == 4 else (0x86DD if ver == 6 else None)
    elif link_type == 113:  # Linux SLL
        if len(raw) < 16:
            return ParsedPacket(frame_number, timestamp, orig_len, "SLL", "Truncated SLL frame")
        ethertype = struct.unpack("!H", raw[14:16])[0]
        offset = 16
    elif link_type == 0:  # BSD Null/Loopback
        if len(raw) < 4:
            return ParsedPacket(frame_number, timestamp, orig_len, "NULL", "Truncated loopback frame")
        family = struct.unpack("<I", raw[:4])[0]
        if family not in (2, 24, 28, 30):
            family = struct.unpack(">I", raw[:4])[0]
        ethertype = 0x0800 if family == 2 else (0x86DD if family in (24, 28, 30) else None)
        offset = 4
    else:
        return ParsedPacket(frame_number, timestamp, orig_len, f"LINK-{link_type}", f"Link-layer frame ({orig_len} bytes)")

    if ethertype == 0x0806:
        return ParsedPacket(frame_number, timestamp, orig_len, "ARP", "Address Resolution Protocol")

    if ethertype not in (0x0800, 0x86DD):
        return ParsedPacket(
            frame_number,
            timestamp,
            orig_len,
            f"ETH-0x{ethertype:04X}" if ethertype else "UNKNOWN",
            f"Non-IP frame ({orig_len} bytes)",
        )

    ip_proto = 0
    src_ip = ""
    dst_ip = ""
    l4_offset = offset

    if ethertype == 0x0800:
        if len(raw) < offset + 20:
            return ParsedPacket(frame_number, timestamp, orig_len, "IPV4", "Truncated IPv4 header")
        ihl = (raw[offset] & 0x0F) * 4
        if ihl < 20 or len(raw) < offset + ihl:
            return ParsedPacket(frame_number, timestamp, orig_len, "IPV4", "Malformed IPv4 header")
        ip_proto = raw[offset + 9]
        src_ip = str(ipaddress.IPv4Address(raw[offset + 12:offset + 16]))
        dst_ip = str(ipaddress.IPv4Address(raw[offset + 16:offset + 20]))
        l4_offset = offset + ihl
    else:
        if len(raw) < offset + 40:
            return ParsedPacket(frame_number, timestamp, orig_len, "IPV6", "Truncated IPv6 header")
        ip_proto = raw[offset + 6]
        src_ip = str(ipaddress.IPv6Address(raw[offset + 8:offset + 24]))
        dst_ip = str(ipaddress.IPv6Address(raw[offset + 24:offset + 40]))
        l4_offset = offset + 40

    l4 = raw[l4_offset:]

    if ip_proto == 6 and len(l4) >= 20:
        sport, dport, _, _, data_off_byte, flags = struct.unpack("!HHIIBB", l4[:14])
        tcp_hdr_len = ((data_off_byte >> 4) & 0x0F) * 4
        app_payload = l4[tcp_hdr_len:] if tcp_hdr_len >= 20 and len(l4) >= tcp_hdr_len else b""

        http_method = None
        http_host = None
        http_uri = None
        protocol = WELL_KNOWN_PROTOCOLS.get(dport) or WELL_KNOWN_PROTOCOLS.get(sport) or "TCP"
        info = f"{sport} -> {dport} [{_format_tcp_flags(flags)}] Len={len(app_payload)}"

        m = HTTP_METHOD_RE.match(app_payload)
        if m:
            protocol = "HTTP"
            http_method = m.group(1).decode("ascii", errors="ignore")
            http_uri = m.group(2).decode("ascii", errors="ignore")
            hm = HTTP_HOST_RE.search(app_payload)
            if hm:
                http_host = hm.group(1).decode("ascii", errors="ignore").strip()
            info = f"{http_method} {http_uri}"
        elif app_payload.startswith(b"HTTP/"):
            protocol = "HTTP"
            first_line = app_payload.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
            info = first_line or info

        return ParsedPacket(
            frame_number=frame_number,
            timestamp=timestamp,
            length=orig_len,
            protocol=protocol,
            info=info,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=sport,
            dst_port=dport,
            ip_proto=6,
            tcp_flags=flags,
            http_method=http_method,
            http_host=http_host,
            http_uri=http_uri,
        )

    if ip_proto == 17 and len(l4) >= 8:
        sport, dport, _, _ = struct.unpack("!HHHH", l4[:8])
        app_payload = l4[8:]
        dns_query = None
        protocol = WELL_KNOWN_PROTOCOLS.get(dport) or WELL_KNOWN_PROTOCOLS.get(sport) or "UDP"
        info = f"{sport} -> {dport} Len={len(app_payload)}"

        if sport == 53 or dport == 53:
            protocol = "DNS"
            dns_query = _extract_dns_qname(app_payload)
            if dns_query:
                info = f"Standard query A {dns_query}"
            else:
                info = f"DNS message ({len(app_payload)} bytes)"

        return ParsedPacket(
            frame_number=frame_number,
            timestamp=timestamp,
            length=orig_len,
            protocol=protocol,
            info=info,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=sport,
            dst_port=dport,
            ip_proto=17,
            dns_query=dns_query,
        )

    if ip_proto in (1, 58):
        proto_name = "ICMPV6" if ip_proto == 58 else "ICMP"
        return ParsedPacket(
            frame_number=frame_number,
            timestamp=timestamp,
            length=orig_len,
            protocol=proto_name,
            info=f"{proto_name} packet ({orig_len} bytes)",
            src_ip=src_ip,
            dst_ip=dst_ip,
            ip_proto=ip_proto,
        )

    return ParsedPacket(
        frame_number=frame_number,
        timestamp=timestamp,
        length=orig_len,
        protocol=f"IP-{ip_proto}",
        info=f"IP protocol {ip_proto} ({orig_len} bytes)",
        src_ip=src_ip,
        dst_ip=dst_ip,
        ip_proto=ip_proto,
    )


def _parse_classic_pcap(data: bytes) -> List[ParsedPacket]:
    endian, ts_div = PCAP_MAGICS[data[:4]]
    _, _, _, _, _, _, link_type = struct.unpack(endian + "IHHIIII", data[:24])
    pos = 24
    packets: List[ParsedPacket] = []

    while pos + 16 <= len(data):
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack(endian + "IIII", data[pos:pos + 16])
        pos += 16
        if pos + incl_len > len(data):
            break
        raw = data[pos:pos + incl_len]
        pos += incl_len
        ts = ts_sec + (ts_sub / ts_div)
        packets.append(_dissect_l3_packet(len(packets) + 1, ts, link_type, raw, orig_len))

    return packets


def _parse_pcapng(data: bytes) -> List[ParsedPacket]:
    pos = 0
    endian = "<"
    interfaces: List[Tuple[int, float]] = []
    packets: List[ParsedPacket] = []

    while pos + 12 <= len(data):
        block_type = data[pos:pos + 4]
        if block_type == PCAPNG_MAGIC and pos + 12 <= len(data):
            byte_order_le = data[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a"
            byte_order_be = data[pos + 8:pos + 12] == b"\x1a\x2b\x3c\x4d"
            if byte_order_le:
                endian = "<"
            elif byte_order_be:
                endian = ">"

        btype_val, block_len = struct.unpack(endian + "II", data[pos:pos + 8])
        if block_len < 12 or pos + block_len > len(data):
            break

        body = data[pos + 8:pos + block_len - 4]
        pos += block_len

        if btype_val == 0x00000001 and len(body) >= 8:  # IDB
            link_type, _, _ = struct.unpack(endian + "HHI", body[:8])
            ts_resol_div = 1_000_000.0
            opt_pos = 8
            while opt_pos + 4 <= len(body):
                opt_code, opt_len = struct.unpack(endian + "HH", body[opt_pos:opt_pos + 4])
                opt_pos += 4
                if opt_code == 0:
                    break
                opt_val = body[opt_pos:opt_pos + opt_len]
                padded = ((opt_len + 3) // 4) * 4
                opt_pos += padded
                if opt_code == 9 and len(opt_val) >= 1:
                    val = opt_val[0]
                    if val & 0x80:
                        ts_resol_div = float(2 ** (val & 0x7F))
                    else:
                        ts_resol_div = float(10 ** val)
            interfaces.append((link_type, ts_resol_div))

        elif btype_val == 0x00000006 and len(body) >= 20:  # EPB
            iface_id, ts_hi, ts_lo, cap_len, orig_len = struct.unpack(endian + "IIIII", body[:20])
            link_type, ts_div = interfaces[iface_id] if iface_id < len(interfaces) else (1, 1_000_000.0)
            raw = body[20:20 + cap_len]
            ts = ((ts_hi << 32) | ts_lo) / ts_div
            packets.append(_dissect_l3_packet(len(packets) + 1, ts, link_type, raw, orig_len))

        elif btype_val == 0x00000003 and len(body) >= 4:  # SPB
            orig_len = struct.unpack(endian + "I", body[:4])[0]
            link_type, _ = interfaces[0] if interfaces else (1, 1_000_000.0)
            raw = body[4:]
            packets.append(_dissect_l3_packet(len(packets) + 1, 0.0, link_type, raw, orig_len))

    return packets


def _parse_capture_binary(data: bytes) -> List[ParsedPacket]:
    _validate_capture_magic(data)
    if data[:4] == PCAPNG_MAGIC:
        return _parse_pcapng(data)
    return _parse_classic_pcap(data)


def _detect_suspicious_activity(
    packets: List[ParsedPacket],
    tcp_syn_count: int,
    tcp_syn_ack_count: int,
    tcp_rst_count: int,
    tcp_total: int,
    dns_domains: Counter[str],
    http_requests: int,
) -> List[CaptureFinding]:
    findings: List[CaptureFinding] = []

    # 1. Port scan / multi-port SYN probing per source IP
    syn_ports_by_src: Dict[str, Set[int]] = defaultdict(set)
    syn_count_by_src: Counter[str] = Counter()
    port_hits: Dict[Tuple[str, str, int], int] = Counter()

    for pkt in packets:
        if pkt.ip_proto == 6 and pkt.dst_port is not None:
            is_syn_only = bool(pkt.tcp_flags & 0x02) and not bool(pkt.tcp_flags & 0x10)
            if is_syn_only and pkt.src_ip:
                syn_ports_by_src[pkt.src_ip].add(pkt.dst_port)
                syn_count_by_src[pkt.src_ip] += 1
            if pkt.dst_port in HIGH_RISK_PORTS and pkt.src_ip and pkt.dst_ip:
                port_hits[(pkt.src_ip, pkt.dst_ip, pkt.dst_port)] += 1

    for src_ip, ports in sorted(syn_ports_by_src.items(), key=lambda x: len(x[1]), reverse=True):
        if len(ports) >= 5:
            sev: CaptureSeverityLevel = "HIGH" if len(ports) >= 8 else "MEDIUM"
            sample_ports = ", ".join(str(p) for p in sorted(ports)[:12])
            findings.append(
                CaptureFinding(
                    title="Multi-Port TCP SYN Probing Detected",
                    severity=sev,
                    category="Port Reconnaissance",
                    description=f"Source {src_ip} initiated SYN probes to {len(ports)} distinct destination ports ({sample_ports}).",
                    source_ip=src_ip,
                    packet_count=syn_count_by_src[src_ip],
                )
            )

    # 2. High-risk destination service ports
    for (src_ip, dst_ip, dport), count in sorted(port_hits.items(), key=lambda x: x[1], reverse=True):
        port_label, port_sev = HIGH_RISK_PORTS[dport]
        findings.append(
            CaptureFinding(
                title=f"Traffic to High-Risk Port {dport}",
                severity=port_sev,
                category="Suspicious Service Port",
                description=f"Observed {count} packet(s) targeting port {dport} ({port_label}) from {src_ip} to {dst_ip}.",
                source_ip=src_ip,
                dest_ip=dst_ip,
                dest_port=dport,
                packet_count=count,
            )
        )

    # 3. SYN flood / high unpaired SYN ratio
    if tcp_syn_count >= 25 and tcp_syn_count > max(10, tcp_syn_ack_count * 4):
        findings.append(
            CaptureFinding(
                title="Elevated Unpaired TCP SYN Volume",
                severity="CRITICAL" if tcp_syn_count >= 100 else "HIGH",
                category="SYN Anomaly",
                description=f"Observed {tcp_syn_count} SYN packets against only {tcp_syn_ack_count} SYN-ACK responses.",
                packet_count=tcp_syn_count,
            )
        )

    # 4. Excessive TCP resets
    if tcp_total >= 10 and tcp_rst_count >= 5 and (tcp_rst_count / tcp_total) > 0.25:
        findings.append(
            CaptureFinding(
                title="Elevated TCP RST Rate",
                severity="MEDIUM",
                category="Connection Rejection",
                description=f"{tcp_rst_count} of {tcp_total} TCP packets carried the RST flag, indicating refused connections or port probing.",
                packet_count=tcp_rst_count,
            )
        )

    # 5. Cleartext HTTP usage
    if http_requests > 0:
        findings.append(
            CaptureFinding(
                title="Unencrypted HTTP Traffic Observed",
                severity="LOW",
                category="Cleartext Protocol",
                description=f"Detected {http_requests} unencrypted HTTP request(s) transmitted in cleartext.",
                packet_count=http_requests,
            )
        )

    # 6. Long DNS queries (potential tunneling)
    for domain, count in dns_domains.items():
        if len(domain) > 60:
            findings.append(
                CaptureFinding(
                    title="Unusually Long DNS Query Name",
                    severity="MEDIUM",
                    category="DNS Anomaly",
                    description=f"Domain query '{domain[:80]}' exceeds 60 characters ({len(domain)} chars), which can indicate tunneling.",
                    packet_count=count,
                )
            )

    findings.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.packet_count), reverse=True)
    return findings


def _build_analysis_response(
    filename: str,
    file_size_bytes: int,
    engine: str,
    tshark_available: bool,
    packets: List[ParsedPacket],
) -> CaptureAnalysisResponse:
    total_packets = len(packets)
    total_bytes = sum(p.length for p in packets)

    timestamps = [p.timestamp for p in packets if p.timestamp > 0]
    if len(timestamps) >= 2:
        min_ts = min(timestamps)
        max_ts = max(timestamps)
        duration_seconds = round(max(0.0, max_ts - min_ts), 4)
        start_time = datetime.fromtimestamp(min_ts, tz=timezone.utc)
        end_time = datetime.fromtimestamp(max_ts, tz=timezone.utc)
    elif len(timestamps) == 1:
        min_ts = timestamps[0]
        duration_seconds = 0.0
        start_time = datetime.fromtimestamp(min_ts, tz=timezone.utc)
        end_time = start_time
    else:
        duration_seconds = 0.0
        start_time = None
        end_time = None

    proto_counts: Counter[str] = Counter()
    src_pkt_counts: Counter[str] = Counter()
    src_byte_counts: Counter[str] = Counter()
    dst_pkt_counts: Counter[str] = Counter()
    dst_byte_counts: Counter[str] = Counter()

    tcp_total = 0
    tcp_syn = 0
    tcp_syn_ack = 0
    tcp_rst = 0
    tcp_fin = 0
    tcp_dst_ports: Set[int] = set()

    udp_total = 0
    udp_dst_ports: Set[int] = set()

    dns_queries_total = 0
    dns_domains: Counter[str] = Counter()

    http_requests_total = 0
    http_methods: Counter[str] = Counter()
    http_hosts: Set[str] = set()
    http_uris: List[str] = []
    seen_uris: Set[str] = set()

    for pkt in packets:
        proto_counts[pkt.protocol] += 1
        if pkt.src_ip:
            src_pkt_counts[pkt.src_ip] += 1
            src_byte_counts[pkt.src_ip] += pkt.length
        if pkt.dst_ip:
            dst_pkt_counts[pkt.dst_ip] += 1
            dst_byte_counts[pkt.dst_ip] += pkt.length

        if pkt.ip_proto == 6:
            tcp_total += 1
            is_syn = bool(pkt.tcp_flags & 0x02)
            is_ack = bool(pkt.tcp_flags & 0x10)
            if is_syn and is_ack:
                tcp_syn_ack += 1
            elif is_syn:
                tcp_syn += 1
            if pkt.tcp_flags & 0x04:
                tcp_rst += 1
            if pkt.tcp_flags & 0x01:
                tcp_fin += 1
            if pkt.dst_port is not None:
                tcp_dst_ports.add(pkt.dst_port)
        elif pkt.ip_proto == 17:
            udp_total += 1
            if pkt.dst_port is not None:
                udp_dst_ports.add(pkt.dst_port)

        if pkt.dns_query:
            dns_queries_total += 1
            dns_domains[pkt.dns_query] += 1

        if pkt.http_method:
            http_requests_total += 1
            http_methods[pkt.http_method] += 1
            if pkt.http_host:
                http_hosts.add(pkt.http_host)
            if pkt.http_uri and pkt.http_uri not in seen_uris:
                seen_uris.add(pkt.http_uri)
                http_uris.append(pkt.http_uri)

    protocols = [
        ProtocolCount(
            protocol=proto,
            count=count,
            percentage=round((count / total_packets) * 100.0, 2) if total_packets else 0.0,
        )
        for proto, count in proto_counts.most_common()
    ]

    source_ips = [
        IpCount(ip=ip, packet_count=cnt, bytes=src_byte_counts[ip])
        for ip, cnt in src_pkt_counts.most_common(MAX_TOP_ITEMS)
    ]
    dest_ips = [
        IpCount(ip=ip, packet_count=cnt, bytes=dst_byte_counts[ip])
        for ip, cnt in dst_pkt_counts.most_common(MAX_TOP_ITEMS)
    ]

    top_domains = [
        DomainCount(domain=dom, count=cnt)
        for dom, cnt in dns_domains.most_common(MAX_TOP_ITEMS)
    ]

    findings = _detect_suspicious_activity(
        packets=packets,
        tcp_syn_count=tcp_syn,
        tcp_syn_ack_count=tcp_syn_ack,
        tcp_rst_count=tcp_rst,
        tcp_total=tcp_total,
        dns_domains=dns_domains,
        http_requests=http_requests_total,
    )

    overall_severity: Optional[CaptureSeverityLevel] = None
    if findings:
        overall_severity = max(findings, key=lambda f: SEVERITY_RANK[f.severity]).severity
    elif total_packets > 0:
        overall_severity = "LOW"

    base_ts = min(timestamps) if timestamps else 0.0
    preview = [
        CapturePacketPreview(
            frame_number=p.frame_number,
            timestamp=round(max(0.0, p.timestamp - base_ts), 6) if p.timestamp > 0 else 0.0,
            protocol=p.protocol,
            source_ip=p.src_ip or "-",
            source_port=p.src_port,
            dest_ip=p.dst_ip or "-",
            dest_port=p.dst_port,
            length=p.length,
            tcp_flags=_format_tcp_flags(p.tcp_flags) if p.ip_proto == 6 else None,
            info=p.info,
        )
        for p in packets[:MAX_PREVIEW_PACKETS]
    ]

    return CaptureAnalysisResponse(
        filename=filename,
        file_size_bytes=file_size_bytes,
        engine="tshark" if engine == "tshark" else "binary",
        tshark_available=tshark_available,
        analyzed_at=datetime.now(timezone.utc),
        total_packets=total_packets,
        total_bytes=total_bytes,
        duration_seconds=duration_seconds,
        start_time=start_time,
        end_time=end_time,
        severity=overall_severity,
        source_ips=source_ips,
        dest_ips=dest_ips,
        protocols=protocols,
        tcp_stats=TcpStats(
            total_packets=tcp_total,
            syn_count=tcp_syn,
            syn_ack_count=tcp_syn_ack,
            rst_count=tcp_rst,
            fin_count=tcp_fin,
            unique_dst_ports=sorted(tcp_dst_ports)[:100],
        ),
        udp_stats=UdpStats(
            total_packets=udp_total,
            unique_dst_ports=sorted(udp_dst_ports)[:100],
        ),
        dns_stats=DnsStats(
            total_queries=dns_queries_total,
            unique_domains=sorted(dns_domains.keys())[:100],
            top_domains=top_domains,
        ),
        http_stats=HttpStats(
            total_requests=http_requests_total,
            methods=dict(http_methods),
            hosts=sorted(http_hosts)[:50],
            uris=http_uris[:50],
        ),
        suspicious_activity=findings,
        packets_preview=preview,
    )


async def _analyze_capture_and_packets(
    filename: str, ext: str, data: bytes
) -> Tuple[CaptureAnalysisResponse, List[ParsedPacket], float]:
    try:
        _validate_capture_magic(data)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    tshark_path = _resolve_tshark_path()
    tshark_available = tshark_path is not None

    if tshark_path:
        temp_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(delete=False, suffix=ext, prefix="netscope_cap_") as tmp:
                tmp.write(data)
                temp_path = Path(tmp.name)

            packets = await _run_tshark(tshark_path, temp_path)
            timestamps = [p.timestamp for p in packets if p.timestamp > 0]
            base_ts = min(timestamps) if timestamps else 0.0
            response = _build_analysis_response(
                filename=filename,
                file_size_bytes=len(data),
                engine="tshark",
                tshark_available=True,
                packets=packets,
            )
            return response, packets, base_ts
        except TimeoutError as exc:
            raise HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT, detail=str(exc))
        except Exception:
            # Fall back to binary parser if TShark invocation fails unexpectedly
            pass
        finally:
            if temp_path and temp_path.exists():
                try:
                    temp_path.unlink()
                except OSError:
                    pass

    try:
        packets = _parse_capture_binary(data)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to parse capture file: {exc}",
        )

    timestamps = [p.timestamp for p in packets if p.timestamp > 0]
    base_ts = min(timestamps) if timestamps else 0.0
    response = _build_analysis_response(
        filename=filename,
        file_size_bytes=len(data),
        engine="binary",
        tshark_available=tshark_available,
        packets=packets,
    )
    return response, packets, base_ts


async def _analyze_capture_bytes(filename: str, ext: str, data: bytes) -> CaptureAnalysisResponse:
    response, _, _ = await _analyze_capture_and_packets(filename=filename, ext=ext, data=data)
    return response


def _packet_model_to_preview(pkt: CapturePacket) -> CapturePacketPreview:
    return CapturePacketPreview(
        id=pkt.id,
        frame_number=pkt.frame_number,
        timestamp=pkt.timestamp,
        protocol=pkt.protocol,
        source_ip=pkt.source_ip,
        source_port=pkt.source_port,
        dest_ip=pkt.dest_ip,
        dest_port=pkt.dest_port,
        length=pkt.length,
        tcp_flags=_format_tcp_flags(pkt.tcp_flags) if pkt.tcp_flags else None,
        info=pkt.info,
    )


def _capture_to_analysis_response(
    capture_row: PacketCapture,
    preview_rows: List[CapturePacket],
    tshark_available: bool,
) -> CaptureAnalysisResponse:
    summary_data = json.loads(capture_row.summary_json)
    return CaptureAnalysisResponse(
        capture_id=capture_row.id,
        filename=capture_row.filename,
        file_size_bytes=capture_row.file_size_bytes,
        engine="tshark" if capture_row.engine == "tshark" else "binary",
        tshark_available=tshark_available,
        analyzed_at=capture_row.created_at,
        total_packets=capture_row.total_packets,
        total_bytes=capture_row.total_bytes,
        duration_seconds=capture_row.duration_seconds,
        start_time=summary_data.get("start_time"),
        end_time=summary_data.get("end_time"),
        severity=capture_row.severity,  # type: ignore[arg-type]
        source_ips=[IpCount(**item) for item in summary_data.get("source_ips", [])],
        dest_ips=[IpCount(**item) for item in summary_data.get("dest_ips", [])],
        protocols=[ProtocolCount(**item) for item in summary_data.get("protocols", [])],
        tcp_stats=TcpStats(**summary_data.get("tcp_stats", {})),
        udp_stats=UdpStats(**summary_data.get("udp_stats", {})),
        dns_stats=DnsStats(**summary_data.get("dns_stats", {})),
        http_stats=HttpStats(**summary_data.get("http_stats", {})),
        suspicious_activity=[
            CaptureFinding(**item) for item in summary_data.get("suspicious_activity", [])
        ],
        packets_preview=[_packet_model_to_preview(p) for p in preview_rows],
    )


async def _persist_capture_analysis(
    db: AsyncSession,
    current_user: User,
    response: CaptureAnalysisResponse,
    packets: List[ParsedPacket],
    base_ts: float,
) -> CaptureAnalysisResponse:
    capture_id = uuid4().hex
    summary_payload = {
        "start_time": response.start_time.isoformat() if response.start_time else None,
        "end_time": response.end_time.isoformat() if response.end_time else None,
        "source_ips": [item.model_dump() for item in response.source_ips],
        "dest_ips": [item.model_dump() for item in response.dest_ips],
        "protocols": [item.model_dump() for item in response.protocols],
        "tcp_stats": response.tcp_stats.model_dump(),
        "udp_stats": response.udp_stats.model_dump(),
        "dns_stats": response.dns_stats.model_dump(),
        "http_stats": response.http_stats.model_dump(),
        "suspicious_activity": [item.model_dump() for item in response.suspicious_activity],
        "findings_count": len(response.suspicious_activity),
    }

    capture_row = PacketCapture(
        id=capture_id,
        user_id=current_user.id,
        filename=response.filename,
        file_size_bytes=response.file_size_bytes,
        engine=response.engine,
        tshark_available=response.tshark_available,
        total_packets=response.total_packets,
        total_bytes=response.total_bytes,
        duration_seconds=response.duration_seconds,
        severity=response.severity,
        summary_json=json.dumps(summary_payload),
        created_at=response.analyzed_at,
    )
    db.add(capture_row)
    await db.flush()

    packet_rows: List[CapturePacket] = [
        CapturePacket(
            capture_id=capture_id,
            frame_number=p.frame_number,
            timestamp=round(max(0.0, p.timestamp - base_ts), 6) if p.timestamp > 0 else 0.0,
            protocol=p.protocol[:32],
            source_ip=(p.src_ip or "-")[:64],
            source_port=p.src_port,
            dest_ip=(p.dst_ip or "-")[:64],
            dest_port=p.dst_port,
            length=p.length,
            tcp_flags=p.tcp_flags,
            info=p.info or "",
            dns_query=p.dns_query[:255] if p.dns_query else None,
            http_method=p.http_method[:16] if p.http_method else None,
            http_host=p.http_host[:255] if p.http_host else None,
            http_uri=p.http_uri,
        )
        for p in packets
    ]

    for start in range(0, len(packet_rows), 500):
        db.add_all(packet_rows[start:start + 500])

    await db.commit()

    preview_res = await db.execute(
        select(CapturePacket)
        .where(CapturePacket.capture_id == capture_id)
        .order_by(CapturePacket.frame_number.asc())
        .limit(MAX_PREVIEW_PACKETS)
    )
    saved_preview = list(preview_res.scalars().all())
    return _capture_to_analysis_response(
        capture_row=capture_row,
        preview_rows=saved_preview,
        tshark_available=response.tshark_available,
    )


async def _get_authorized_capture(
    db: AsyncSession,
    capture_id: str,
    current_user: User,
) -> PacketCapture:
    res = await db.execute(select(PacketCapture).where(PacketCapture.id == capture_id))
    capture_row = res.scalar_one_or_none()
    if not capture_row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Capture '{capture_id}' not found",
        )
    if capture_row.user_id != current_user.id and not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: you do not own this packet capture",
        )
    return capture_row


@router.get("/status", response_model=CaptureEngineStatus)
async def get_capture_status():
    tshark_path = _resolve_tshark_path()
    tshark_version = await _get_tshark_version(tshark_path) if tshark_path else None
    sample_path = _resolve_sample_capture_path()
    return CaptureEngineStatus(
        tshark_available=tshark_path is not None,
        tshark_version=tshark_version,
        active_engine="tshark" if tshark_path else "binary",
        sample_available=sample_path is not None,
        sample_filename=sample_path.name if sample_path else None,
        max_file_size_mb=settings.CAPTURE_MAX_FILE_SIZE_MB,
    )


@router.get("", response_model=List[CaptureListItem])
async def list_captures(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(PacketCapture)
        .where(PacketCapture.user_id == current_user.id)
        .order_by(PacketCapture.created_at.desc())
        .limit(50)
    )
    rows = res.scalars().all()
    items: List[CaptureListItem] = []
    for row in rows:
        try:
            summary = json.loads(row.summary_json)
            findings_count = int(summary.get("findings_count", len(summary.get("suspicious_activity", []))))
        except Exception:
            findings_count = 0
        items.append(
            CaptureListItem(
                capture_id=row.id,
                filename=row.filename,
                file_size_bytes=row.file_size_bytes,
                engine="tshark" if row.engine == "tshark" else "binary",
                total_packets=row.total_packets,
                total_bytes=row.total_bytes,
                duration_seconds=row.duration_seconds,
                severity=row.severity,  # type: ignore[arg-type]
                findings_count=findings_count,
                created_at=row.created_at,
            )
        )
    return items


@router.post("/upload", response_model=CaptureAnalysisResponse)
@limiter.limit(settings.CAPTURE_RATE_LIMIT)
async def upload_capture_file(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    filename, data = await _extract_uploaded_file(request, _max_file_bytes())
    ext = Path(filename).suffix.lower()
    response, packets, base_ts = await _analyze_capture_and_packets(filename=filename, ext=ext, data=data)
    result = await _persist_capture_analysis(
        db=db,
        current_user=current_user,
        response=response,
        packets=packets,
        base_ts=base_ts,
    )
    await write_audit_log(
        db,
        action="capture.upload",
        request=request,
        user_id=current_user.id,
        resource_type="packet_capture",
        resource_id=result.capture_id,
        detail=result.filename,
    )
    return result


@router.post("/sample", response_model=CaptureAnalysisResponse)
@limiter.limit(settings.CAPTURE_RATE_LIMIT)
async def analyze_sample_capture(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    sample_path = _resolve_sample_capture_path()
    if not sample_path or not sample_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No sample capture file is available on the server.",
        )

    data = sample_path.read_bytes()
    response, packets, base_ts = await _analyze_capture_and_packets(
        filename=sample_path.name,
        ext=sample_path.suffix.lower() or ".pcap",
        data=data,
    )
    result = await _persist_capture_analysis(
        db=db,
        current_user=current_user,
        response=response,
        packets=packets,
        base_ts=base_ts,
    )
    await write_audit_log(
        db,
        action="capture.sample",
        request=request,
        user_id=current_user.id,
        resource_type="packet_capture",
        resource_id=result.capture_id,
        detail=result.filename,
    )
    return result


# ==============================================================================
# Live Capture & Interface Management (TShark / Npcap)
# ==============================================================================

IFACE_LINE_RE = re.compile(r"^\s*(\d+)\.\s+([^\s]+)(?:\s+\((.+)\))?\s*$")


@dataclass
class _LiveSession:
    user_id: int
    capture_id: str
    interface_id: str
    interface_device: str
    interface_name: str
    target_filter: Optional[str]
    bpf_filter: Optional[str]
    max_packets: int
    started_at: datetime
    process: Optional[asyncio.subprocess.Process] = None
    reader_task: Optional[asyncio.Task] = None
    ws_cfg_dir: Optional[tempfile.TemporaryDirectory] = None
    active: bool = True
    error: Optional[str] = None
    packets: Optional[List[ParsedPacket]] = None
    flushed_count: int = 0
    bytes_captured: int = 0
    base_ts: Optional[float] = None
    stop_requested: bool = False


_live_sessions: Dict[int, _LiveSession] = {}
_live_lock = asyncio.Lock()


async def _list_tshark_interfaces(tshark_path: str) -> List[NetworkInterfaceInfo]:
    with tempfile.TemporaryDirectory(prefix="netscope_ws_if_") as ws_cfg_dir:
        env = os.environ.copy()
        env["WIRESHARK_CONFIG_DIR"] = ws_cfg_dir
        proc = await asyncio.create_subprocess_exec(
            tshark_path,
            "-D",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=8.0)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            raise HTTPException(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                detail="Timed out detecting network interfaces via TShark.",
            )

        stdout_text = stdout.decode("utf-8", errors="replace")
        stderr_text = stderr.decode("utf-8", errors="replace").strip()
        if proc.returncode != 0 and not stdout_text.strip():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=stderr_text or "Failed to enumerate network interfaces via TShark/Npcap.",
            )

        interfaces: List[NetworkInterfaceInfo] = []
        for line in stdout_text.splitlines():
            m = IFACE_LINE_RE.match(line)
            if not m:
                continue
            idx, device, desc = m.group(1), m.group(2), (m.group(3) or "").strip()
            # Skip non-network ETW / extcap pseudo-devices
            if device.lower() in {"etwdump", "randpkt", "sshdump", "udpdump", "ciscodump"}:
                continue
            display_name = desc or device
            is_loopback = "loopback" in display_name.lower() or "loopback" in device.lower() or device == "lo"
            interfaces.append(
                NetworkInterfaceInfo(
                    id=idx,
                    device=device,
                    name=display_name,
                    is_loopback=is_loopback,
                )
            )
        if not interfaces and proc.returncode != 0:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=stderr_text or "No usable capture interfaces detected via TShark/Npcap.",
            )
        return interfaces


def _validate_live_target_filter(raw_target: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """
    Validates an optional target IP or CIDR subnet for authorized capture filtering
    and converts it to a safe BPF expression.
    """
    if not raw_target or not raw_target.strip():
        return None, None
    clean = raw_target.strip()
    if len(clean) > 64:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target filter exceeds maximum length.",
        )

    if "/" in clean:
        try:
            net = ipaddress.ip_network(clean, strict=False)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid target CIDR subnet. Example: 192.168.1.0/24",
            )
        if net.is_link_local or net.is_multicast or net.is_unspecified:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Link-local, multicast, or unspecified subnets are not permitted.",
            )
        if net.version == 4 and net.prefixlen < settings.MAX_CIDR_PREFIX:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Subnet /{net.prefixlen} is too broad. Minimum allowed prefix is /{settings.MAX_CIDR_PREFIX}.",
            )
        if net.version == 6 and net.prefixlen < 120:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="IPv6 subnet prefix must be /120 or narrower.",
            )
        return str(net), f"net {str(net)}"

    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid target IP address or CIDR subnet.",
        )
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Link-local, multicast, or unspecified IP addresses are not permitted.",
        )
    return str(ip), f"host {str(ip)}"


def _build_summary_json_from_response(response: CaptureAnalysisResponse) -> str:
    payload = {
        "start_time": response.start_time.isoformat() if response.start_time else None,
        "end_time": response.end_time.isoformat() if response.end_time else None,
        "source_ips": [item.model_dump() for item in response.source_ips],
        "dest_ips": [item.model_dump() for item in response.dest_ips],
        "protocols": [item.model_dump() for item in response.protocols],
        "tcp_stats": response.tcp_stats.model_dump(),
        "udp_stats": response.udp_stats.model_dump(),
        "dns_stats": response.dns_stats.model_dump(),
        "http_stats": response.http_stats.model_dump(),
        "suspicious_activity": [item.model_dump() for item in response.suspicious_activity],
        "findings_count": len(response.suspicious_activity),
    }
    return json.dumps(payload)


async def _flush_live_session_to_db(session: _LiveSession) -> None:
    if session.packets is None:
        return
    all_packets = list(session.packets)
    start_idx = session.flushed_count
    new_packets = all_packets[start_idx:]

    if session.base_ts is None:
        ts_list = [p.timestamp for p in all_packets if p.timestamp > 0]
        if ts_list:
            session.base_ts = min(ts_list)
    base_ts = session.base_ts or 0.0

    response = _build_analysis_response(
        filename=f"live_{re.sub(r'[^a-zA-Z0-9_-]+', '_', session.interface_name)}.pcapng",
        file_size_bytes=session.bytes_captured,
        engine="tshark",
        tshark_available=True,
        packets=all_packets,
    )

    async with AsyncSessionLocal() as db:
        res = await db.execute(select(PacketCapture).where(PacketCapture.id == session.capture_id))
        cap_row = res.scalar_one_or_none()
        if not cap_row:
            return

        if new_packets:
            packet_rows = [
                CapturePacket(
                    capture_id=session.capture_id,
                    frame_number=p.frame_number,
                    timestamp=round(max(0.0, p.timestamp - base_ts), 6) if p.timestamp > 0 else 0.0,
                    protocol=p.protocol[:32],
                    source_ip=(p.src_ip or "-")[:64],
                    source_port=p.src_port,
                    dest_ip=(p.dst_ip or "-")[:64],
                    dest_port=p.dst_port,
                    length=p.length,
                    tcp_flags=p.tcp_flags,
                    info=p.info or "",
                    dns_query=p.dns_query[:255] if p.dns_query else None,
                    http_method=p.http_method[:16] if p.http_method else None,
                    http_host=p.http_host[:255] if p.http_host else None,
                    http_uri=p.http_uri,
                )
                for p in new_packets
            ]
            db.add_all(packet_rows)
            session.flushed_count = len(all_packets)

        cap_row.file_size_bytes = session.bytes_captured
        cap_row.total_packets = response.total_packets
        cap_row.total_bytes = response.total_bytes
        cap_row.duration_seconds = response.duration_seconds
        cap_row.severity = response.severity
        cap_row.summary_json = _build_summary_json_from_response(response)
        await db.commit()


async def _live_capture_reader(session: _LiveSession) -> None:
    proc = session.process
    if not proc or not proc.stdout:
        session.active = False
        return

    if session.packets is None:
        session.packets = []

    last_flush = asyncio.get_running_loop().time()
    stderr_lines: List[str] = []

    async def _drain_stderr() -> None:
        if not proc.stderr:
            return
        while True:
            raw = await proc.stderr.readline()
            if not raw:
                break
            text = raw.decode("utf-8", errors="replace").strip()
            if text:
                stderr_lines.append(text)

    stderr_task = asyncio.create_task(_drain_stderr())

    try:
        while not session.stop_requested and len(session.packets) < session.max_packets:
            try:
                raw_line = await asyncio.wait_for(proc.stdout.readline(), timeout=0.5)
            except asyncio.TimeoutError:
                now = asyncio.get_running_loop().time()
                if now - last_flush >= 0.8 and len(session.packets) > session.flushed_count:
                    await _flush_live_session_to_db(session)
                    last_flush = now
                if proc.returncode is not None:
                    break
                continue

            if not raw_line:
                break

            line = raw_line.decode("utf-8", errors="replace")
            next_frame = len(session.packets) + 1
            pkt = _parse_tshark_line(line, fallback_frame=next_frame)
            if pkt is None:
                continue

            # Enforce strictly unique sequential frame_number for this capture
            pkt.frame_number = next_frame
            session.packets.append(pkt)
            session.bytes_captured += pkt.length

            now = asyncio.get_running_loop().time()
            if (len(session.packets) - session.flushed_count) >= 10 or (now - last_flush) >= 0.8:
                await _flush_live_session_to_db(session)
                last_flush = now

        # Stop subprocess if max_packets reached or stop requested
        if proc.returncode is None:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), timeout=3.0)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
            except ProcessLookupError:
                pass

        await stderr_task

        if proc.returncode not in (0, None, -15, 1, 15) and not session.stop_requested and not session.packets:
            err_msg = " | ".join(stderr_lines[-3:]) if stderr_lines else f"TShark exited with code {proc.returncode}"
            session.error = err_msg
        elif stderr_lines and not session.packets and not session.stop_requested:
            joined = " | ".join(stderr_lines[-3:])
            if any(k in joined.lower() for k in ("permission", "denied", "no such device", "couldn't", "failed", "error")):
                session.error = joined

        await _flush_live_session_to_db(session)
    except Exception as exc:
        session.error = str(exc)
    finally:
        session.active = False
        if session.ws_cfg_dir is not None:
            try:
                session.ws_cfg_dir.cleanup()
            except Exception:
                pass
            session.ws_cfg_dir = None


async def _stop_session(session: _LiveSession) -> None:
    session.stop_requested = True
    if session.process and session.process.returncode is None:
        try:
            session.process.terminate()
        except ProcessLookupError:
            pass
    if session.reader_task and not session.reader_task.done():
        try:
            await asyncio.wait_for(session.reader_task, timeout=5.0)
        except asyncio.TimeoutError:
            if session.process and session.process.returncode is None:
                try:
                    session.process.kill()
                except ProcessLookupError:
                    pass
            try:
                await asyncio.wait_for(session.reader_task, timeout=2.0)
            except Exception:
                pass
    session.active = False


async def stop_all_live_captures() -> None:
    async with _live_lock:
        sessions = list(_live_sessions.values())
        _live_sessions.clear()
    for sess in sessions:
        await _stop_session(sess)


def _session_to_status(session: Optional[_LiveSession]) -> LiveCaptureStatusResponse:
    if not session:
        return LiveCaptureStatusResponse(active=False)
    dur = (datetime.now(timezone.utc) - session.started_at).total_seconds()
    return LiveCaptureStatusResponse(
        active=session.active,
        capture_id=session.capture_id,
        interface_id=session.interface_id,
        interface_name=session.interface_name,
        target_filter=session.target_filter,
        packets_captured=len(session.packets) if session.packets is not None else 0,
        bytes_captured=session.bytes_captured,
        duration_seconds=round(max(0.0, dur), 2),
        started_at=session.started_at,
        error=session.error,
    )


@router.get("/interfaces", response_model=List[NetworkInterfaceInfo])
async def get_capture_interfaces(
    current_user: User = Depends(require_admin_user),
):
    del current_user
    tshark_path = _resolve_tshark_path()
    if not tshark_path:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="TShark / Wireshark CLI was not found on the server. Install Wireshark with Npcap to enable live capture.",
        )
    return await _list_tshark_interfaces(tshark_path)


@router.get("/live/status", response_model=LiveCaptureStatusResponse)
async def get_live_capture_status(
    current_user: User = Depends(require_admin_user),
):
    session = _live_sessions.get(current_user.id)
    return _session_to_status(session)


@router.post("/live/start", response_model=LiveCaptureStatusResponse)
async def start_live_capture(
    body: LiveCaptureStartRequest,
    current_user: User = Depends(require_admin_user),
    db: AsyncSession = Depends(get_db),
):
    tshark_path = _resolve_tshark_path()
    if not tshark_path:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="TShark / Npcap is unavailable on the server.",
        )

    interfaces = await _list_tshark_interfaces(tshark_path)
    req_iface = body.interface.strip()
    matched_iface: Optional[NetworkInterfaceInfo] = None
    for iface in interfaces:
        if iface.id == req_iface or iface.device == req_iface or iface.name.lower() == req_iface.lower():
            matched_iface = iface
            break

    if not matched_iface:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Network interface '{req_iface}' is unavailable or not found.",
        )

    target_norm, bpf_filter = _validate_live_target_filter(body.target_filter)

    async with _live_lock:
        existing = _live_sessions.get(current_user.id)
        if existing and existing.active:
            await _stop_session(existing)

        capture_id = uuid4().hex
        now = datetime.now(timezone.utc)
        safe_iface_label = re.sub(r"[^a-zA-Z0-9_-]+", "_", matched_iface.name).strip("_") or "iface"
        filename = f"live_{safe_iface_label}_{now.strftime('%H%M%S')}.pcapng"

        empty_response = _build_analysis_response(
            filename=filename,
            file_size_bytes=0,
            engine="tshark",
            tshark_available=True,
            packets=[],
        )
        cap_row = PacketCapture(
            id=capture_id,
            user_id=current_user.id,
            filename=filename,
            file_size_bytes=0,
            engine="tshark",
            tshark_available=True,
            total_packets=0,
            total_bytes=0,
            duration_seconds=0.0,
            severity="LOW",
            summary_json=_build_summary_json_from_response(empty_response),
            created_at=now,
        )
        db.add(cap_row)
        await db.commit()

        cmd = [
            tshark_path,
            "-n",
            "-l",
            "-i",
            matched_iface.id,
            "-c",
            str(body.max_packets),
        ]
        if bpf_filter:
            cmd.extend(["-f", bpf_filter])
        cmd.extend([
            "-T",
            "fields",
            "-E",
            "separator=/t",
            "-E",
            "occurrence=f",
        ])
        for f_name in TSHARK_FIELDS:
            cmd.extend(["-e", f_name])

        ws_cfg_dir = tempfile.TemporaryDirectory(prefix="netscope_ws_live_")
        env = os.environ.copy()
        env["WIRESHARK_CONFIG_DIR"] = ws_cfg_dir.name

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
        except PermissionError as exc:
            ws_cfg_dir.cleanup()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied starting packet capture: {exc}",
            )
        except Exception as exc:
            ws_cfg_dir.cleanup()
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to start TShark live capture: {exc}",
            )

        session = _LiveSession(
            user_id=current_user.id,
            capture_id=capture_id,
            interface_id=matched_iface.id,
            interface_device=matched_iface.device,
            interface_name=matched_iface.name,
            target_filter=target_norm,
            bpf_filter=bpf_filter,
            max_packets=body.max_packets,
            started_at=now,
            process=proc,
            ws_cfg_dir=ws_cfg_dir,
            active=True,
            packets=[],
        )
        session.reader_task = asyncio.create_task(_live_capture_reader(session))
        _live_sessions[current_user.id] = session

        # Brief check to catch immediate startup errors (e.g., Npcap permission denied / invalid filter)
        await asyncio.sleep(0.35)
        if session.error:
            startup_error = session.error
            await _stop_session(session)
            if _live_sessions.get(current_user.id) is session:
                _live_sessions.pop(current_user.id, None)
            # Remove the empty capture row created for the failed session
            await db.execute(delete(CapturePacket).where(CapturePacket.capture_id == capture_id))
            await db.execute(delete(PacketCapture).where(PacketCapture.id == capture_id))
            await db.commit()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Live capture failed: {startup_error}",
            )

        return _session_to_status(session)


@router.post("/live/stop", response_model=CaptureAnalysisResponse)
async def stop_live_capture(
    current_user: User = Depends(require_admin_user),
    db: AsyncSession = Depends(get_db),
):
    async with _live_lock:
        session = _live_sessions.get(current_user.id)
        if not session:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No live capture session found for this user.",
            )
        await _stop_session(session)
        capture_id = session.capture_id

    capture_row = await _get_authorized_capture(db, capture_id, current_user)
    preview_res = await db.execute(
        select(CapturePacket)
        .where(CapturePacket.capture_id == capture_id)
        .order_by(CapturePacket.frame_number.asc())
        .limit(MAX_PREVIEW_PACKETS)
    )
    preview_rows = list(preview_res.scalars().all())
    return _capture_to_analysis_response(
        capture_row=capture_row,
        preview_rows=preview_rows,
        tshark_available=True,
    )


@router.delete("", response_model=ClearCapturesResponse)
async def clear_all_captures(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    # Stop any active live capture belonging to this user before deleting records
    async with _live_lock:
        session = _live_sessions.pop(current_user.id, None)
    if session:
        await _stop_session(session)

    cap_ids_res = await db.execute(
        select(PacketCapture.id).where(PacketCapture.user_id == current_user.id)
    )
    capture_ids = [row[0] for row in cap_ids_res.all()]

    deleted_packets = 0
    if capture_ids:
        pkt_count_res = await db.execute(
            select(func.count(CapturePacket.id)).where(CapturePacket.capture_id.in_(capture_ids))
        )
        deleted_packets = int(pkt_count_res.scalar() or 0)
        await db.execute(
            delete(CapturePacket).where(CapturePacket.capture_id.in_(capture_ids))
        )
        await db.execute(
            delete(PacketCapture).where(PacketCapture.id.in_(capture_ids))
        )
        await db.commit()

    return ClearCapturesResponse(
        deleted_captures=len(capture_ids),
        deleted_packets=deleted_packets,
        message=f"Cleared {deleted_packets} packet(s) across {len(capture_ids)} capture(s).",
    )


@router.delete("/{capture_id}", response_model=ClearCapturesResponse)
async def delete_capture(
    capture_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    capture_row = await _get_authorized_capture(db, capture_id, current_user)

    async with _live_lock:
        session = _live_sessions.get(capture_row.user_id)
        if session and session.capture_id == capture_id:
            _live_sessions.pop(capture_row.user_id, None)
        else:
            session = None
    if session:
        await _stop_session(session)

    pkt_count_res = await db.execute(
        select(func.count(CapturePacket.id)).where(CapturePacket.capture_id == capture_id)
    )
    deleted_packets = int(pkt_count_res.scalar() or 0)

    await db.execute(delete(CapturePacket).where(CapturePacket.capture_id == capture_id))
    await db.execute(delete(PacketCapture).where(PacketCapture.id == capture_id))
    await db.commit()

    return ClearCapturesResponse(
        deleted_captures=1,
        deleted_packets=deleted_packets,
        message=f"Deleted capture '{capture_row.filename}' ({deleted_packets} packets).",
    )


@router.get("/{capture_id}", response_model=CaptureAnalysisResponse)
async def get_capture_summary(
    capture_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    capture_row = await _get_authorized_capture(db, capture_id, current_user)
    preview_res = await db.execute(
        select(CapturePacket)
        .where(CapturePacket.capture_id == capture_id)
        .order_by(CapturePacket.frame_number.asc())
        .limit(MAX_PREVIEW_PACKETS)
    )
    preview_rows = list(preview_res.scalars().all())
    tshark_available = _resolve_tshark_path() is not None
    return _capture_to_analysis_response(
        capture_row=capture_row,
        preview_rows=preview_rows,
        tshark_available=tshark_available,
    )


@router.get("/{capture_id}/packets", response_model=CapturePacketsPageResponse)
async def get_capture_packets(
    capture_id: str,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    protocol: Optional[str] = Query(None),
    ip: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    order: str = Query("asc", pattern="^(asc|desc)$"),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    capture_row = await _get_authorized_capture(db, capture_id, current_user)

    filters = [CapturePacket.capture_id == capture_id]

    if protocol and protocol.strip().upper() != "ALL":
        proto_upper = protocol.strip().upper()
        if proto_upper in ("TLS", "HTTPS"):
            filters.append(
                or_(
                    func.upper(CapturePacket.protocol) == "TLS",
                    func.upper(CapturePacket.protocol).like("TLSV%"),
                    func.upper(CapturePacket.protocol) == "HTTPS",
                    func.upper(CapturePacket.protocol).like("SSL%"),
                )
            )
        else:
            filters.append(func.upper(CapturePacket.protocol) == proto_upper)

    if ip and ip.strip():
        ip_term = f"%{ip.strip()}%"
        filters.append(
            or_(
                CapturePacket.source_ip.ilike(ip_term),
                CapturePacket.dest_ip.ilike(ip_term),
            )
        )

    if search and search.strip():
        term = search.strip()
        like_term = f"%{term}%"
        search_clauses = [
            CapturePacket.source_ip.ilike(like_term),
            CapturePacket.dest_ip.ilike(like_term),
            CapturePacket.protocol.ilike(like_term),
            CapturePacket.info.ilike(like_term),
            CapturePacket.dns_query.ilike(like_term),
            CapturePacket.http_host.ilike(like_term),
            CapturePacket.http_uri.ilike(like_term),
        ]
        if term.isdigit():
            port_num = int(term)
            search_clauses.append(CapturePacket.source_port == port_num)
            search_clauses.append(CapturePacket.dest_port == port_num)
            search_clauses.append(CapturePacket.frame_number == port_num)
        elif term.count(":") == 1:
            host_part, port_part = term.rsplit(":", 1)
            host_part = host_part.strip()
            port_part = port_part.strip()
            if host_part and port_part.isdigit():
                port_num = int(port_part)
                host_like = f"%{host_part}%"
                search_clauses.append(
                    (CapturePacket.source_ip.ilike(host_like)) & (CapturePacket.source_port == port_num)
                )
                search_clauses.append(
                    (CapturePacket.dest_ip.ilike(host_like)) & (CapturePacket.dest_port == port_num)
                )
        filters.append(or_(*search_clauses))

    count_res = await db.execute(select(func.count(CapturePacket.id)).where(*filters))
    filtered_total = int(count_res.scalar() or 0)

    total_pages = max(1, math.ceil(filtered_total / page_size)) if filtered_total > 0 else 1
    safe_page = min(page, total_pages)
    offset = (safe_page - 1) * page_size

    order_col = (
        CapturePacket.frame_number.desc()
        if order == "desc"
        else CapturePacket.frame_number.asc()
    )
    pkt_res = await db.execute(
        select(CapturePacket)
        .where(*filters)
        .order_by(order_col)
        .offset(offset)
        .limit(page_size)
    )
    rows = list(pkt_res.scalars().all())

    return CapturePacketsPageResponse(
        capture_id=capture_id,
        total_packets=capture_row.total_packets,
        filtered_total=filtered_total,
        page=safe_page,
        page_size=page_size,
        total_pages=total_pages,
        packets=[_packet_model_to_preview(r) for r in rows],
    )
