import asyncio
import ipaddress
import re
import socket
from datetime import datetime, timezone
from typing import List, Optional, Tuple
from uuid import uuid4

import httpx
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from audit import write_audit_log
from auth import get_current_user, limiter
from config import settings
from database import AsyncSessionLocal, get_db
from models import ScanJob, ScanResult, User
from schemas import (
    ScanCreateRequest,
    ScanJobResponse,
    ScanResultResponse,
    ScanSummaryResponse,
)

router = APIRouter(prefix="/scan", tags=["scanner"])

HOSTNAME_REGEX = re.compile(
    r"^(?!-)[a-zA-Z0-9-]{1,63}(?<!-)(\.[a-zA-Z0-9-]{1,63}(?<!-))*$"
)

WELL_KNOWN_SERVICES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    993: "imaps",
    995: "pop3s",
    1433: "ms-sql-s",
    1521: "oracle",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    8888: "http-alt",
    9200: "elasticsearch",
    27017: "mongodb",
}

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
    993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379,
    8000, 8080, 8443, 8888, 9200, 27017,
]


def _assert_in_allowed_scope(ip_str: str) -> None:
    allowed_raw = settings.SCAN_ALLOWED_CIDRS
    allowed_nets = [
        ipaddress.ip_network(cidr, strict=False)
        for cidr in (allowed_raw if isinstance(allowed_raw, list) else [])
    ]
    if not allowed_nets:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No authorized scan scope is configured (SCAN_ALLOWED_CIDRS is empty).",
        )
    ip_obj = ipaddress.ip_address(ip_str)
    for net in allowed_nets:
        if ip_obj.version == net.version and ip_obj in net:
            return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"Target '{ip_str}' is outside the configured authorized scan scope (SCAN_ALLOWED_CIDRS).",
    )


async def validate_and_expand_target(raw_target: str) -> Tuple[str, str, List[str]]:
    """
    Validates user input against strict security controls and authorized scan allowlist.
    Rejects malicious characters, shell injection patterns, out-of-scope targets, and broad CIDRs.
    Returns (clean_target, target_type, list_of_ip_strings).
    """
    clean = raw_target.strip()
    if not clean or len(clean) > 255:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target cannot be empty and must not exceed 255 characters",
        )

    # 1. Check for CIDR notation
    if "/" in clean:
        try:
            network = ipaddress.ip_network(clean, strict=False)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid CIDR network block notation",
            )

        if network.is_link_local or network.is_multicast or network.is_unspecified:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Scanning link-local, multicast, or unspecified networks is prohibited",
            )

        if network.version == 4:
            if network.prefixlen < settings.MAX_CIDR_PREFIX:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"CIDR prefix /{network.prefixlen} is too broad. Minimum allowed prefix is /{settings.MAX_CIDR_PREFIX} (max 256 hosts).",
                )
            hosts = [str(ip) for ip in network.hosts()]
            if not hosts:
                hosts = [str(network.network_address)]
            for h in hosts:
                h_ip = ipaddress.ip_address(h)
                if h_ip.is_link_local or h_ip.is_multicast or h_ip.is_unspecified:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Scanning link-local, multicast, or unspecified addresses is prohibited",
                    )
                _assert_in_allowed_scope(h)
            return clean, "cidr", hosts
        else:
            if network.prefixlen < 120:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="IPv6 CIDR prefix is too broad. Minimum allowed prefix is /120.",
                )
            hosts = [str(ip) for ip in network.hosts()][:256]
            for h in hosts:
                h_ip = ipaddress.ip_address(h)
                if h_ip.is_link_local or h_ip.is_multicast or h_ip.is_unspecified:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Scanning link-local, multicast, or unspecified addresses is prohibited",
                    )
                _assert_in_allowed_scope(h)
            return clean, "cidr", hosts

    # 2. Check for Single IP (IPv4 or IPv6)
    try:
        ip = ipaddress.ip_address(clean)
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Scanning link-local, multicast, or unspecified addresses is prohibited",
            )
        _assert_in_allowed_scope(str(ip))
        return str(ip), "ip", [str(ip)]
    except ValueError:
        pass

    # 3. Check for Hostname / Domain
    if not HOSTNAME_REGEX.match(clean) or clean.startswith("-") or ".." in clean:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid target. Must be a valid IPv4/IPv6 address, RFC-compliant hostname, or capped CIDR range.",
        )

    try:
        # Resolve hostname to verify reachable DNS
        resolved = await asyncio.to_thread(socket.gethostbyname, clean)
        resolved_ip = ipaddress.ip_address(resolved)
        is_explicit_localhost = clean.lower() == "localhost" and resolved_ip.is_loopback
        if (
            (resolved_ip.is_loopback and not is_explicit_localhost)
            or resolved_ip.is_link_local
            or resolved_ip.is_multicast
            or resolved_ip.is_unspecified
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Target resolves to a restricted address ({resolved}) and cannot be scanned",
            )
        _assert_in_allowed_scope(resolved)
        return clean, "hostname", [resolved]
    except socket.gaierror:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Hostname '{clean}' could not be resolved by DNS",
        )


async def lookup_threat_intel(ip_str: str) -> Optional[str]:
    """
    Performs outbound threat intelligence lookup for public IP addresses using httpx.
    """
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback:
            return None

        async with httpx.AsyncClient(timeout=2.0) as client:
            resp = await client.get(f"https://ipwhois.app/json/{ip_str}")
            if resp.status_code == 200:
                data = resp.json()
                if data.get("success", False):
                    org = data.get("org", "Unknown Org")
                    country = data.get("country", "Unknown")
                    asn = data.get("asn", "Unknown ASN")
                    return f"ASN: {asn} | Org: {org} | Country: {country}"
    except Exception:
        pass
    return None


async def probe_port(
    host: str,
    port: int,
    timeout: float,
    semaphore: asyncio.Semaphore,
) -> Optional[dict]:
    """
    Pure asyncio TCP port probe with lightweight banner detection.
    """
    async with semaphore:
        reader = None
        writer = None
        try:
            conn_coro = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(conn_coro, timeout=timeout)
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return None
        except Exception:
            return None

        # Port is OPEN
        service = WELL_KNOWN_SERVICES.get(port, "unknown")
        banner = None

        try:
            # Send HTTP probe for web ports
            if port in (80, 8000, 8080, 8888):
                writer.write(
                    f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: NetscopeAI-Scanner/2.0\r\n\r\n".encode("latin-1")
                )
                await writer.drain()

            # Read greeting banner or response
            raw_banner = await asyncio.wait_for(reader.read(512), timeout=0.8)
            if raw_banner:
                decoded = raw_banner.decode("utf-8", errors="replace").strip()
                lines = [line.strip() for line in decoded.splitlines() if line.strip()]
                if lines:
                    banner = lines[0][:200]
        except Exception:
            pass
        finally:
            if writer:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

        return {
            "ip_address": host,
            "port": port,
            "protocol": "tcp",
            "state": "open",
            "service": service,
            "banner": banner,
        }


async def run_scan_job(
    job_id: str,
    hosts: List[str],
    ports: List[int],
    timeout: float,
):
    """
    Background worker that runs the asynchronous port scanner and records results.
    """
    async with AsyncSessionLocal() as session:
        # Set job status to running
        result = await session.execute(select(ScanJob).where(ScanJob.id == job_id))
        job = result.scalar_one_or_none()
        if not job:
            return

        job.status = "running"
        await session.commit()

        semaphore = asyncio.Semaphore(settings.SCAN_CONCURRENCY)
        tasks = []
        for host in hosts:
            for port in ports:
                tasks.append(probe_port(host, port, timeout, semaphore))

        try:
            probe_results = await asyncio.gather(*tasks, return_exceptions=True)

            open_results = []
            for res in probe_results:
                if isinstance(res, dict) and res.get("state") == "open":
                    open_results.append(res)

            # Optional threat-intel enrichment for unique hosts
            intel_cache = {}
            for res in open_results:
                host_ip = res["ip_address"]
                if host_ip not in intel_cache:
                    intel_cache[host_ip] = await lookup_threat_intel(host_ip)

                intel = intel_cache.get(host_ip)
                banner_text = res["banner"]
                if intel:
                    banner_text = f"[{intel}] {banner_text}" if banner_text else f"[{intel}]"

                scan_res = ScanResult(
                    job_id=job_id,
                    ip_address=res["ip_address"],
                    port=res["port"],
                    protocol=res["protocol"],
                    state=res["state"],
                    service=res["service"],
                    banner=banner_text,
                    scanned_at=datetime.now(timezone.utc),
                )
                session.add(scan_res)

            job.status = "completed"
            job.completed_at = datetime.now(timezone.utc)
            await session.commit()

        except Exception as e:
            job.status = "failed"
            job.error_message = str(e)
            job.completed_at = datetime.now(timezone.utc)
            await session.commit()


@router.post("", response_model=ScanJobResponse, status_code=status.HTTP_202_ACCEPTED)
@limiter.limit(settings.SCAN_RATE_LIMIT)
async def create_scan(
    request: Request,
    body: ScanCreateRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    clean_target, target_type, hosts = await validate_and_expand_target(body.target)

    # Validate and bound requested ports
    if body.ports is not None:
        if not body.ports:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Port list cannot be empty",
            )
        if len(body.ports) > 100:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Maximum of 100 custom ports allowed per scan request",
            )
        for p in body.ports:
            if not (1 <= p <= 65535):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid port number: {p}. Must be between 1 and 65535.",
                )
        selected_ports = sorted(list(set(body.ports)))
    else:
        selected_ports = DEFAULT_PORTS

    timeout = body.timeout if body.timeout is not None else settings.SCAN_TIMEOUT_SECONDS

    # Create ScanJob record
    job = ScanJob(
        id=uuid4().hex,
        target=clean_target,
        target_type=target_type,
        status="pending",
        created_by_id=current_user.id,
        created_at=datetime.now(timezone.utc),
    )
    db.add(job)
    await db.commit()
    await db.refresh(job)

    await write_audit_log(
        db,
        action="scan.create",
        request=request,
        user_id=current_user.id,
        resource_type="scan_job",
        resource_id=job.id,
        detail=f"target={job.target}",
    )

    # Dispatch scan task to background tasks
    background_tasks.add_task(
        run_scan_job,
        job.id,
        hosts,
        selected_ports,
        timeout,
    )

    return ScanJobResponse(
        id=job.id,
        target=job.target,
        target_type=job.target_type,
        status=job.status,
        created_at=job.created_at,
        completed_at=job.completed_at,
        error_message=job.error_message,
        results=[],
    )


@router.get("/history", response_model=List[ScanSummaryResponse])
async def get_scan_history(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    query = (
        select(
            ScanJob,
            func.count(ScanResult.id).label("open_ports_count"),
        )
        .outerjoin(ScanResult, ScanJob.id == ScanResult.job_id)
        .where(ScanJob.created_by_id == current_user.id)
        .group_by(ScanJob.id)
        .order_by(ScanJob.created_at.desc())
    )
    res = await db.execute(query)
    rows = res.all()

    summaries = []
    for job, count in rows:
        summaries.append(
            ScanSummaryResponse(
                id=job.id,
                target=job.target,
                target_type=job.target_type,
                status=job.status,
                created_at=job.created_at,
                completed_at=job.completed_at,
                open_ports_count=count,
            )
        )
    return summaries


@router.get("/{scan_id}", response_model=ScanJobResponse)
async def get_scan_by_id(
    scan_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    query = (
        select(ScanJob)
        .options(selectinload(ScanJob.results))
        .where(ScanJob.id == scan_id)
    )
    result = await db.execute(query)
    job = result.scalar_one_or_none()

    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan job with ID '{scan_id}' not found",
        )

    # Non-admin users may only see their own scans
    if job.created_by_id != current_user.id and not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: you do not own this scan job",
        )

    return job
