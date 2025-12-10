from __future__ import annotations
import datetime as dt
import ipaddress
import json
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional

@dataclass
class SuspiciousIpFinding:
    log_type: str
    ip: str
    reason: str
    count: int

@dataclass
class SuspiciousUaFinding:
    log_type: str
    user_agent: str
    reason: str
    count: int

@dataclass
class SuspiciousLoginFinding:
    user: str
    source_ip: str
    first_failure: str
    success_time: str
    failure_count_before_success: int

def _load_json_lines(path: Path) -> Iterable[Dict]:
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue

def analyze_cloudtrail_for_bruteforce(path: Path, window_minutes: int = 15, min_failures: int = 5) -> List[SuspiciousIpFinding]:
    """Detect IPs with many failed console logins in a short window."""
    events: List[Dict] = list(_load_json_lines(path))
    failures: List[Dict] = []
    for e in events:
        if e.get("eventName") != "ConsoleLogin":
            continue
        if e.get("responseElements", {}).get("ConsoleLogin") == "Failure" or e.get("errorMessage"):
            failures.append(e)
    failures.sort(key=lambda x: x.get("eventTime", ""))
    findings: List[SuspiciousIpFinding] = []
    per_ip_window: Dict[str, List[dt.datetime]] = defaultdict(list)
    for e in failures:
        ip = e.get("sourceIPAddress")
        if not ip:
            continue
        try:
            ts = dt.datetime.fromisoformat(e["eventTime"].replace("Z", "+00:00"))
        except Exception:
            continue
        window = per_ip_window[ip]
        window.append(ts)
        cutoff = ts - dt.timedelta(minutes=window_minutes)
        per_ip_window[ip] = [t for t in window if t >= cutoff]
        if len(per_ip_window[ip]) == min_failures:
            findings.append(
                SuspiciousIpFinding(
                    log_type="cloudtrail",
                    ip=ip,
                    reason=f">= {min_failures} failed ConsoleLogin events within {window_minutes} minutes",
                    count=len(per_ip_window[ip]),
                )
            )
    return findings

def analyze_cloudtrail_for_suspicious_logins(path: Path, window_minutes: int = 30, min_failures_before_success: int = 3) -> List[SuspiciousLoginFinding]:
    """Detect patterns like: multiple failures followed by a success from same IP & user."""
    events: List[Dict] = list(_load_json_lines(path))
    console_events = [e for e in events if e.get("eventName") == "ConsoleLogin"]
    console_events.sort(key=lambda x: x.get("eventTime", ""))
    findings: List[SuspiciousLoginFinding] = []
    state: Dict[tuple, List[dt.datetime]] = defaultdict(list)
    for e in console_events:
        user = e.get("userIdentity", {}).get("arn") or e.get("userIdentity", {}).get("userName") or "unknown"
        ip = e.get("sourceIPAddress") or "unknown"
        try:
            ts = dt.datetime.fromisoformat(e["eventTime"].replace("Z", "+00:00"))
        except Exception:
            continue
        key = (user, ip)
        is_failure = e.get("responseElements", {}).get("ConsoleLogin") == "Failure" or bool(e.get("errorMessage"))
        is_success = e.get("responseElements", {}).get("ConsoleLogin") == "Success" and not e.get("errorMessage")
        if is_failure:
            window = state[key]
            window.append(ts)
            cutoff = ts - dt.timedelta(minutes=window_minutes)
            state[key] = [t for t in window if t >= cutoff]
        elif is_success:
            failures = [t for t in state.get(key, []) if ts - t <= dt.timedelta(minutes=window_minutes)]
            if len(failures) >= min_failures_before_success:
                findings.append(
                    SuspiciousLoginFinding(
                        user=user,
                        source_ip=ip,
                        first_failure=min(failures).isoformat(),
                        success_time=ts.isoformat(),
                        failure_count_before_success=len(failures),
                    )
                )
            state[key] = []
    return findings

def analyze_cloudtrail_for_suspicious_user_agents(path: Path, min_count_threshold: int = 3) -> List[SuspiciousUaFinding]:
    """Detect uncommon or clearly scripted user agents on ConsoleLogin events."""
    events: List[Dict] = list(_load_json_lines(path))
    console_events = [e for e in events if e.get("eventName") == "ConsoleLogin"]
    uas = [e.get("userAgent") or "" for e in console_events]
    counter = Counter(uas)
    findings: List[SuspiciousUaFinding] = []
    suspicious_keywords = ["curl", "python-requests", "bot", "scanner", "nmap", "sqlmap"]
    for ua, cnt in counter.items():
        if not ua:
            continue
        lowered = ua.lower()
        keyword_hit = any(k in lowered for k in suspicious_keywords)
        if keyword_hit or cnt <= min_count_threshold:
            reason = "rare user agent in dataset"
            if keyword_hit:
                reason = "user agent contains scanner/script keyword"
            findings.append(
                SuspiciousUaFinding(
                    log_type="cloudtrail",
                    user_agent=ua,
                    reason=reason,
                    count=cnt,
                )
            )
    return findings

def analyze_waf_for_bad_ips(path: Path, min_blocked: int = 20) -> List[SuspiciousIpFinding]:
    """Detect IPs repeatedly blocked by WAF (possible scanners)."""
    events: List[Dict] = list(_load_json_lines(path))
    ip_counter: Counter = Counter()
    for e in events:
        action = e.get("action") or e.get("terminatingRuleType")
        if not action:
            continue
        if str(action).upper() not in {"BLOCK", "COUNT"}:
            continue
        ip = e.get("clientIp") or e.get("httpRequest", {}).get("clientIp")
        if not ip:
            continue
        ip_counter[ip] += 1
    findings: List[SuspiciousIpFinding] = []
    for ip, cnt in ip_counter.items():
        if cnt >= min_blocked:
            findings.append(
                SuspiciousIpFinding(
                    log_type="waf",
                    ip=ip,
                    reason=f"WAF blocked/observed {cnt} requests from this IP",
                    count=cnt,
                )
            )
    return findings

def analyze_waf_for_suspicious_user_agents(path: Path, min_count_threshold: int = 5) -> List[SuspiciousUaFinding]:
    """Detect uncommon or clearly scripted user agents from WAF logs."""
    events: List[Dict] = list(_load_json_lines(path))
    uas: List[str] = []
    for e in events:
        headers = e.get("httpRequest", {}).get("headers", [])
        ua_value = ""
        for h in headers:
            if h.get("name", "").lower() == "user-agent":
                ua_value = h.get("value", "")
                break
        if ua_value:
            uas.append(ua_value)
    counter = Counter(uas)
    findings: List[SuspiciousUaFinding] = []
    suspicious_keywords = ["curl", "python-requests", "bot", "scanner", "nmap", "sqlmap"]
    for ua, cnt in counter.items():
        lowered = ua.lower()
        keyword_hit = any(k in lowered for k in suspicious_keywords)
        if keyword_hit or cnt <= min_count_threshold:
            reason = "rare user agent in dataset"
            if keyword_hit:
                reason = "user agent contains scanner/script keyword"
            findings.append(
                SuspiciousUaFinding(
                    log_type="waf",
                    user_agent=ua,
                    reason=reason,
                    count=cnt,
                )
            )
    return findings

def _parse_vpc_flow_line(line: str) -> Optional[Dict[str, str]]:
    parts = line.split()
    if len(parts) < 14:
        return None
    keys = [
        "version",
        "account_id",
        "interface_id",
        "srcaddr",
        "dstaddr",
        "srcport",
        "dstport",
        "protocol",
        "packets",
        "bytes",
        "start",
        "end",
        "action",
        "log_status",
    ]
    return dict(zip(keys, parts[: len(keys)]))

def analyze_vpc_flow_for_scanners(path: Path, min_distinct_ports: int = 10) -> List[SuspiciousIpFinding]:
    """Detect potential port scanners based on many distinct destination ports from same source IP."""
    per_src_ports: Dict[str, set] = defaultdict(set)
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parsed = _parse_vpc_flow_line(line)
            if not parsed:
                continue
            if parsed.get("action") != "REJECT":
                continue
            src = parsed.get("srcaddr")
            dport = parsed.get("dstport")
            if not src or not dport:
                continue
            per_src_ports[src].add(dport)
    findings: List[SuspiciousIpFinding] = []
    for ip, ports in per_src_ports.items():
        if len(ports) >= min_distinct_ports:
            findings.append(
                SuspiciousIpFinding(
                    log_type="vpcflow",
                    ip=ip,
                    reason=f"source IP hit {len(ports)}+ distinct destination ports (possible port scan)",
                    count=len(ports),
                )
            )

    return findings