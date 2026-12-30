"""Defensive Security Log Analyzer Engine.

Pure standard-library module that parses common web access logs, Linux auth/SSH
logs, and structured JSONL application logs, then applies transparent,
configurable defensive detection rules to surface suspicious patterns and
recommended remediations.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 7, "low": 3, "info": 1}


@dataclass
class DetectionConfig:
    failed_login_threshold: int = 5
    request_burst_threshold: int = 25
    window_minutes: int = 5
    error_ratio_threshold: float = 0.5
    error_min_requests: int = 8
    app_error_burst_threshold: int = 4

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "DetectionConfig":
        if not data:
            return cls()
        def clamp_int(key: str, default: int, lo: int, hi: int) -> int:
            try:
                val = int(data.get(key, default))
            except (TypeError, ValueError):
                return default
            return max(lo, min(hi, val))

        def clamp_float(key: str, default: float, lo: float, hi: float) -> float:
            try:
                val = float(data.get(key, default))
            except (TypeError, ValueError):
                return default
            return max(lo, min(hi, val))

        return cls(
            failed_login_threshold=clamp_int("failed_login_threshold", 5, 2, 1000),
            request_burst_threshold=clamp_int("request_burst_threshold", 25, 5, 10000),
            window_minutes=clamp_int("window_minutes", 5, 1, 1440),
            error_ratio_threshold=clamp_float("error_ratio_threshold", 0.5, 0.1, 1.0),
            error_min_requests=clamp_int("error_min_requests", 8, 2, 1000),
            app_error_burst_threshold=clamp_int("app_error_burst_threshold", 4, 2, 1000),
        )


@dataclass
class LogEvent:
    line_no: int
    raw: str
    log_type: str  # "access", "auth", "jsonl", "unknown"
    timestamp: Optional[datetime]
    source_ip: Optional[str] = None
    user: Optional[str] = None
    method: Optional[str] = None
    path: Optional[str] = None
    status: Optional[int] = None
    user_agent: Optional[str] = None
    level: Optional[str] = None
    action: Optional[str] = None
    message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "line_no": self.line_no,
            "raw": self.raw,
            "log_type": self.log_type,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source_ip": self.source_ip,
            "user": self.user,
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "user_agent": self.user_agent,
            "level": self.level,
            "action": self.action,
            "message": self.message,
        }


@dataclass
class Alert:
    id: str
    rule_id: str
    title: str
    category: str
    severity: str
    source: str
    count: int
    first_seen: Optional[str]
    last_seen: Optional[str]
    description: str
    remediation: str
    evidence: List[Dict[str, Any]] = field(default_factory=list)


# --- Regex patterns for log parsing ---

ACCESS_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/\d\.\d)?"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

SYSLOG_PREFIX_RE = re.compile(
    r'^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))\s+'
    r'(?P<host>\S+)\s+(?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$'
)

SSH_FAILED_RE = re.compile(
    r'Failed\s+(?:password|publickey)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)',
    re.IGNORECASE,
)

SSH_INVALID_USER_RE = re.compile(
    r'Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)',
    re.IGNORECASE,
)

SSH_ACCEPTED_RE = re.compile(
    r'Accepted\s+(?:password|publickey|keyboard-interactive/pam)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)',
    re.IGNORECASE,
)

SUDO_FAIL_RE = re.compile(
    r'(?:authentication failure|incorrect password attempts|user NOT in sudoers)',
    re.IGNORECASE,
)

SUDO_USER_RE = re.compile(r'^\s*(?P<user>[a-zA-Z0-9._-]+)\s*:|\buser=(?P<kv_user>[a-zA-Z0-9._-]+)')
IP_IN_TEXT_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

# Defensive pattern indicators for alerting on suspicious incoming web probes
SENSITIVE_PATHS_RE = re.compile(
    r'(?i)(/\.env|/\.git|/\.htaccess|/wp-admin|/wp-login\.php|/xmlrpc\.php|'
    r'/phpmyadmin|/admin/config|/actuator/env|/server-status|/etc/passwd|'
    r'/\.aws/credentials|/backup\.sql|/db\.sql|/\.ssh/)',
)

PATH_TRAVERSAL_RE = re.compile(r'(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|%2e%2e%5c)')

INJECTION_PATTERN_RE = re.compile(
    r'(?i)(union\s+select|or\s+1\s*=\s*1|<script|%3cscript|javascript:|'
    r'\bexec\s*\(|\bsleep\s*\(\d+\)|\bwaitfor\s+delay|\$\{jndi:)',
)

AUTOMATED_UA_RE = re.compile(
    r'(?i)\b(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|hydra|'
    r'nuclei|acunetix|burpsuite|wpscan|fuzz|curl/|python-requests|go-http-client)\b'
)

RULE_CATALOG: List[Dict[str, str]] = [
    {
        "rule_id": "DEF-AUTH-001",
        "title": "Repeated Failed Logins (Possible Brute-Force)",
        "category": "Authentication",
        "default_severity": "high",
        "description": "Detects a high number of failed authentication attempts from the same IP within a configured time window.",
        "remediation": "Enable rate limiting or Fail2ban, enforce account lockout, disable password SSH auth in favor of keys, and require MFA.",
    },
    {
        "rule_id": "DEF-AUTH-002",
        "title": "Success After Repeated Failures",
        "category": "Authentication",
        "default_severity": "critical",
        "description": "Flags a successful login from a source IP that previously generated multiple failed login attempts.",
        "remediation": "Verify the login with the account owner immediately, revoke active sessions if unauthorized, rotate credentials, and inspect audit trails.",
    },
    {
        "rule_id": "DEF-AUTH-003",
        "title": "Privilege Escalation / Sudo Failure",
        "category": "Privilege",
        "default_severity": "medium",
        "description": "Detects repeated failed sudo authentication attempts or users attempting sudo without authorization.",
        "remediation": "Review sudoers group membership, enforce least privilege, and alert administrators on repeated failed privilege elevations.",
    },
    {
        "rule_id": "DEF-WEB-001",
        "title": "Request Rate Burst",
        "category": "Availability",
        "default_severity": "medium",
        "description": "Detects an unusually high volume of HTTP requests from a single source IP inside the configured time window.",
        "remediation": "Apply per-IP rate limiting at the reverse proxy/CDN, enable caching for public routes, and consider bot/anomaly filtering.",
    },
    {
        "rule_id": "DEF-WEB-002",
        "title": "Sensitive Path Probing",
        "category": "Reconnaissance",
        "default_severity": "high",
        "description": "Flags requests targeting sensitive configuration files, credentials, backups, or administrative endpoints.",
        "remediation": "Block access to dotfiles and internal admin paths at the web server, move secrets out of web roots, and deploy WAF rules.",
    },
    {
        "rule_id": "DEF-WEB-003",
        "title": "Path Traversal / Injection Signature",
        "category": "Web Attack",
        "default_severity": "critical",
        "description": "Detects suspicious request strings matching traversal, SQL/script injection, or JNDI-style log probe patterns.",
        "remediation": "Use parameterized queries, strict input validation, output encoding, canonical path checks, and keep frameworks/WAF rules updated.",
    },
    {
        "rule_id": "DEF-WEB-004",
        "title": "High 4xx/5xx Error Ratio",
        "category": "Anomaly",
        "default_severity": "medium",
        "description": "Detects sources generating a disproportionately high share of client or server HTTP errors.",
        "remediation": "Investigate application error logs and routing rules; block abusive sources if scanning, or fix misconfigured clients/endpoints.",
    },
    {
        "rule_id": "DEF-WEB-005",
        "title": "Automated / Non-Browser User-Agent Activity",
        "category": "Reconnaissance",
        "default_severity": "low",
        "description": "Identifies repeated requests using empty or known automated HTTP client / scanner User-Agent strings.",
        "remediation": "Audit whether the traffic comes from authorized monitoring/CI tools; otherwise rate-limit or challenge unexpected automation.",
    },
    {
        "rule_id": "DEF-APP-001",
        "title": "Application Error / Critical Spike",
        "category": "Application",
        "default_severity": "high",
        "description": "Detects bursts of ERROR, CRITICAL, or FATAL events in structured JSONL application logs.",
        "remediation": "Triage stack traces immediately, correlate with recent deployments, check dependency health, and verify alerting thresholds.",
    },
]


def _parse_iso_or_common_ts(raw_ts: str) -> Optional[datetime]:
    raw_ts = raw_ts.strip()
    if raw_ts.endswith("Z"):
        raw_ts = raw_ts[:-1] + "+00:00"
    for fmt in (
        "%d/%b/%Y:%H:%M:%S %z",
        "%d/%b/%Y:%H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(raw_ts, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    # Classic syslog timestamp: "Dec 30 08:12:34" (no year)
    try:
        current_year = datetime.now(timezone.utc).year
        dt = datetime.strptime(f"{current_year} {raw_ts}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _parse_jsonl_line(line_no: int, line: str) -> Optional[LogEvent]:
    stripped = line.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return None
    try:
        obj = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    ts_raw = obj.get("timestamp") or obj.get("ts") or obj.get("time") or obj.get("@timestamp")
    ts = _parse_iso_or_common_ts(str(ts_raw)) if ts_raw else None

    source_ip = obj.get("ip") or obj.get("source_ip") or obj.get("client_ip") or obj.get("remote_addr")
    if source_ip is not None:
        source_ip = str(source_ip)

    user = obj.get("user") or obj.get("username") or obj.get("actor")
    if user is not None:
        user = str(user)

    status_val = obj.get("status") or obj.get("status_code")
    status = None
    if status_val is not None:
        try:
            status = int(status_val)
        except (TypeError, ValueError):
            status = None

    level = obj.get("level") or obj.get("severity")
    if level is not None:
        level = str(level).upper()

    message = str(obj.get("message") or obj.get("msg") or obj.get("event") or stripped)
    action = obj.get("action") or obj.get("event_type")
    if action is not None:
        action = str(action).lower()

    # Infer auth action from JSONL fields when possible
    msg_lower = message.lower()
    if not action:
        if any(tok in msg_lower for tok in ("login failed", "failed login", "invalid password", "auth_failed", "unauthorized")):
            action = "login_failed"
        elif any(tok in msg_lower for tok in ("login success", "authenticated", "auth_success")):
            action = "login_success"

    path = obj.get("path") or obj.get("url") or obj.get("endpoint")
    method = obj.get("method")
    ua = obj.get("user_agent") or obj.get("ua")

    return LogEvent(
        line_no=line_no,
        raw=line,
        log_type="jsonl",
        timestamp=ts,
        source_ip=source_ip,
        user=user,
        method=str(method).upper() if method else None,
        path=str(path) if path else None,
        status=status,
        user_agent=str(ua) if ua else None,
        level=level,
        action=action,
        message=message,
    )


def _parse_access_line(line_no: int, line: str) -> Optional[LogEvent]:
    match = ACCESS_LOG_RE.match(line.strip())
    if not match:
        return None
    ts = _parse_iso_or_common_ts(match.group("time"))
    user = match.group("user")
    if user == "-":
        user = None
    status = int(match.group("status"))
    ua = match.group("ua")
    method = match.group("method")
    path = match.group("path")
    return LogEvent(
        line_no=line_no,
        raw=line,
        log_type="access",
        timestamp=ts,
        source_ip=match.group("ip"),
        user=user,
        method=method,
        path=path,
        status=status,
        user_agent=ua,
        level="ERROR" if status >= 500 else ("WARN" if status >= 400 else "INFO"),
        action="http_request",
        message=f"{method} {path} -> {status}",
    )


def _parse_auth_line(line_no: int, line: str) -> Optional[LogEvent]:
    match = SYSLOG_PREFIX_RE.match(line.strip())
    if not match:
        return None
    ts = _parse_iso_or_common_ts(match.group("ts"))
    proc = match.group("proc").lower()
    msg = match.group("msg")

    action = "system_event"
    source_ip = None
    user = None
    level = "INFO"

    m_fail = SSH_FAILED_RE.search(msg)
    m_inv = SSH_INVALID_USER_RE.search(msg)
    m_acc = SSH_ACCEPTED_RE.search(msg)

    if m_fail:
        action = "login_failed"
        user = m_fail.group("user")
        source_ip = m_fail.group("ip")
        level = "WARN"
    elif m_inv:
        action = "login_failed"
        user = m_inv.group("user")
        source_ip = m_inv.group("ip")
        level = "WARN"
    elif m_acc:
        action = "login_success"
        user = m_acc.group("user")
        source_ip = m_acc.group("ip")
        level = "INFO"
    elif "sudo" in proc and SUDO_FAIL_RE.search(msg):
        action = "sudo_failed"
        level = "WARN"
        m_user = SUDO_USER_RE.search(msg)
        if m_user:
            user = m_user.group("user") or m_user.group("kv_user")
        ip_m = IP_IN_TEXT_RE.search(msg)
        if ip_m:
            source_ip = ip_m.group(0)
    else:
        ip_m = IP_IN_TEXT_RE.search(msg)
        if ip_m:
            source_ip = ip_m.group(0)
        if "error" in msg.lower() or "failed" in msg.lower():
            level = "WARN"

    return LogEvent(
        line_no=line_no,
        raw=line,
        log_type="auth",
        timestamp=ts,
        source_ip=source_ip,
        user=user,
        level=level,
        action=action,
        message=f"{match.group('proc')}: {msg}",
    )


def parse_logs(text: str, log_format: str = "auto") -> Tuple[List[LogEvent], Dict[str, int]]:
    events: List[LogEvent] = []
    counts: Counter[str] = Counter()

    for idx, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        event: Optional[LogEvent] = None
        if log_format == "jsonl":
            event = _parse_jsonl_line(idx, line)
        elif log_format == "access":
            event = _parse_access_line(idx, line)
        elif log_format == "auth":
            event = _parse_auth_line(idx, line)
        else:
            event = (
                _parse_jsonl_line(idx, line)
                or _parse_access_line(idx, line)
                or _parse_auth_line(idx, line)
            )
        if event is None:
            event = LogEvent(
                line_no=idx,
                raw=line,
                log_type="unknown",
                timestamp=None,
                level="INFO",
                message=line.strip()[:300],
            )
        events.append(event)
        counts[event.log_type] += 1

    return events, dict(counts)


def _window_peak(events: List[LogEvent], window_seconds: int) -> List[LogEvent]:
    """Return the densest sliding-window slice of timestamped events, or all if untimed."""
    timed = sorted([e for e in events if e.timestamp is not None], key=lambda e: e.timestamp)  # type: ignore[arg-type,return-value]
    if not timed:
        return events

    best_slice: List[LogEvent] = []
    left = 0
    for right in range(len(timed)):
        while (timed[right].timestamp - timed[left].timestamp).total_seconds() > window_seconds:  # type: ignore[operator]
            left += 1
        current = timed[left : right + 1]
        if len(current) > len(best_slice):
            best_slice = current
    return best_slice


def _time_bounds(events: List[LogEvent]) -> Tuple[Optional[str], Optional[str]]:
    ts_list = sorted(e.timestamp for e in events if e.timestamp is not None)
    if not ts_list:
        return None, None
    return ts_list[0].isoformat(), ts_list[-1].isoformat()


def _evidence_sample(events: List[LogEvent], limit: int = 8) -> List[Dict[str, Any]]:
    return [
        {
            "line_no": e.line_no,
            "timestamp": e.timestamp.isoformat() if e.timestamp else None,
            "summary": e.message[:220],
            "raw": e.raw[:400],
        }
        for e in events[:limit]
    ]


def analyze_logs(
    text: str,
    log_format: str = "auto",
    config: Optional[DetectionConfig] = None,
) -> Dict[str, Any]:
    cfg = config or DetectionConfig()
    events, format_counts = parse_logs(text, log_format=log_format)
    window_seconds = cfg.window_minutes * 60

    alerts: List[Alert] = []
    alert_counter = 0

    def add_alert(
        rule_id: str,
        title: str,
        category: str,
        severity: str,
        source: str,
        evts: List[LogEvent],
        description: str,
        remediation: str,
    ) -> None:
        nonlocal alert_counter
        alert_counter += 1
        first_seen, last_seen = _time_bounds(evts)
        alerts.append(
            Alert(
                id=f"ALT-{alert_counter:04d}",
                rule_id=rule_id,
                title=title,
                category=category,
                severity=severity,
                source=source,
                count=len(evts),
                first_seen=first_seen,
                last_seen=last_seen,
                description=description,
                remediation=remediation,
                evidence=_evidence_sample(evts),
            )
        )

    # Groupings
    failed_logins_by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
    success_logins_by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
    sudo_fails_by_user: Dict[str, List[LogEvent]] = defaultdict(list)
    http_by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
    sensitive_probes_by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
    injection_probes_by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
    automated_ua_by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
    app_errors: List[LogEvent] = []

    for e in events:
        src = e.source_ip or "unknown"
        if e.action == "login_failed" or (e.log_type == "access" and e.status in (401, 403) and e.path and re.search(r"(?i)(login|auth|token|signin)", e.path)):
            failed_logins_by_ip[src].append(e)
        if e.action == "login_success":
            success_logins_by_ip[src].append(e)
        if e.action == "sudo_failed":
            sudo_fails_by_user[e.user or "unknown"].append(e)

        if e.log_type == "access":
            http_by_ip[src].append(e)
            if e.path:
                if PATH_TRAVERSAL_RE.search(e.path) or INJECTION_PATTERN_RE.search(e.path):
                    injection_probes_by_ip[src].append(e)
                if SENSITIVE_PATHS_RE.search(e.path):
                    sensitive_probes_by_ip[src].append(e)
            if e.user_agent is not None:
                if e.user_agent.strip() in ("", "-") or AUTOMATED_UA_RE.search(e.user_agent):
                    automated_ua_by_ip[src].append(e)
        elif e.log_type == "jsonl":
            if e.path:
                if PATH_TRAVERSAL_RE.search(e.path) or INJECTION_PATTERN_RE.search(e.path):
                    injection_probes_by_ip[src].append(e)
                if SENSITIVE_PATHS_RE.search(e.path):
                    sensitive_probes_by_ip[src].append(e)
            if e.level in ("ERROR", "CRITICAL", "FATAL"):
                app_errors.append(e)

    # Rule DEF-AUTH-001: Repeated failed logins
    for ip, evts in failed_logins_by_ip.items():
        peak = _window_peak(evts, window_seconds)
        if len(peak) >= cfg.failed_login_threshold:
            users = sorted({e.user for e in peak if e.user})
            user_note = f" targeting account(s): {', '.join(users[:5])}" if users else ""
            severity = "critical" if len(peak) >= cfg.failed_login_threshold * 2 else "high"
            add_alert(
                "DEF-AUTH-001",
                "Repeated Failed Logins (Possible Brute-Force)",
                "Authentication",
                severity,
                ip,
                peak,
                f"{len(peak)} failed login attempts from {ip} within a {cfg.window_minutes}-minute window{user_note}.",
                "Enable Fail2ban or IP rate limiting, enforce account lockout thresholds, prefer SSH key authentication, and require MFA.",
            )

    # Rule DEF-AUTH-002: Success after repeated failures
    for ip, successes in success_logins_by_ip.items():
        fails = failed_logins_by_ip.get(ip, [])
        if len(fails) < max(3, cfg.failed_login_threshold // 2):
            continue
        for succ in successes:
            prior_fails = [
                f for f in fails
                if (f.timestamp and succ.timestamp and 0 <= (succ.timestamp - f.timestamp).total_seconds() <= window_seconds * 2)
                or ((not f.timestamp or not succ.timestamp) and f.line_no < succ.line_no)
            ]
            if len(prior_fails) >= max(3, cfg.failed_login_threshold // 2):
                combined = prior_fails[-5:] + [succ]
                add_alert(
                    "DEF-AUTH-002",
                    "Success After Repeated Failures",
                    "Authentication",
                    "critical",
                    ip,
                    combined,
                    f"Successful login for user '{succ.user or 'unknown'}' from {ip} after {len(prior_fails)} failed attempts.",
                    "Confirm authorization with the account owner, revoke active sessions if unexpected, rotate passwords/keys, and audit post-login actions.",
                )

    # Rule DEF-AUTH-003: Sudo / privilege failures
    for user, evts in sudo_fails_by_user.items():
        if evts:
            add_alert(
                "DEF-AUTH-003",
                "Privilege Escalation / Sudo Failure",
                "Privilege",
                "medium",
                f"user:{user}",
                evts,
                f"{len(evts)} failed or unauthorized sudo attempt(s) recorded for '{user}'.",
                "Verify sudoers permissions, enforce least privilege, and review host access logs for lateral movement.",
            )

    # Rule DEF-WEB-001: Request burst
    for ip, evts in http_by_ip.items():
        peak = _window_peak(evts, window_seconds)
        if len(peak) >= cfg.request_burst_threshold:
            severity = "high" if len(peak) >= cfg.request_burst_threshold * 2 else "medium"
            add_alert(
                "DEF-WEB-001",
                "Request Rate Burst",
                "Availability",
                severity,
                ip,
                peak,
                f"{len(peak)} HTTP requests from {ip} within a {cfg.window_minutes}-minute window (threshold: {cfg.request_burst_threshold}).",
                "Configure reverse-proxy/CDN rate limiting, cache static responses, and review whether the source is an authorized crawler or monitor.",
            )

    # Rule DEF-WEB-002: Sensitive path probing
    for ip, evts in sensitive_probes_by_ip.items():
        paths = sorted({(e.path or "").split("?")[0] for e in evts if e.path})
        severity = "high" if len(evts) >= 3 else "medium"
        add_alert(
            "DEF-WEB-002",
            "Sensitive Path Probing",
            "Reconnaissance",
            severity,
            ip,
            evts,
            f"{len(evts)} request(s) from {ip} targeted sensitive endpoints: {', '.join(paths[:6])}.",
            "Deny access to dotfiles and backup files at the web server, restrict admin panels by VPN/IP allowlist, and rotate any exposed secrets.",
        )

    # Rule DEF-WEB-003: Path traversal / injection pattern
    for ip, evts in injection_probes_by_ip.items():
        add_alert(
            "DEF-WEB-003",
            "Path Traversal / Injection Signature",
            "Web Attack",
            "critical",
            ip,
            evts,
            f"{len(evts)} request(s) from {ip} matched traversal, SQL/script injection, or log-lookup probe patterns.",
            "Ensure endpoints use parameterized queries, strict allowlist validation, canonical path resolution, output encoding, and updated WAF rules.",
        )

    # Rule DEF-WEB-004: High error ratio
    for ip, evts in http_by_ip.items():
        if len(evts) < cfg.error_min_requests:
            continue
        errors = [e for e in evts if e.status is not None and e.status >= 400]
        ratio = len(errors) / len(evts)
        if ratio >= cfg.error_ratio_threshold:
            add_alert(
                "DEF-WEB-004",
                "High 4xx/5xx Error Ratio",
                "Anomaly",
                "medium",
                ip,
                errors,
                f"{ip} triggered {len(errors)} error responses out of {len(evts)} requests ({ratio:.0%}).",
                "Inspect whether this reflects automated scanning, a broken API client, or a server-side fault; apply throttling if abusive.",
            )

    # Rule DEF-WEB-005: Automated User-Agent activity
    for ip, evts in automated_ua_by_ip.items():
        if len(evts) >= 2:
            uas = sorted({(e.user_agent or "(empty)")[:40] for e in evts})
            add_alert(
                "DEF-WEB-005",
                "Automated / Non-Browser User-Agent Activity",
                "Reconnaissance",
                "low",
                ip,
                evts,
                f"{len(evts)} request(s) from {ip} used automated or empty User-Agent strings: {', '.join(uas[:4])}.",
                "Confirm whether traffic matches authorized uptime checks or scripts; apply bot protection or rate limits to unexpected clients.",
            )

    # Rule DEF-APP-001: Application error spike
    if app_errors:
        peak = _window_peak(app_errors, window_seconds)
        if len(peak) >= cfg.app_error_burst_threshold:
            add_alert(
                "DEF-APP-001",
                "Application Error / Critical Spike",
                "Application",
                "high",
                "application",
                peak,
                f"{len(peak)} ERROR/CRITICAL/FATAL log entries occurred within a {cfg.window_minutes}-minute window.",
                "Correlate with recent deployments, inspect stack traces and downstream service health, and verify rollback readiness.",
            )

    # Sort alerts by severity desc, then count desc
    alerts.sort(key=lambda a: (-SEVERITY_ORDER.get(a.severity, 0), -a.count, a.rule_id))

    # Build source IP / actor summary
    source_events: Counter[str] = Counter()
    source_errors: Counter[str] = Counter()
    source_alerts: Counter[str] = Counter()
    source_score: Counter[str] = Counter()
    source_max_sev: Dict[str, str] = {}

    for e in events:
        if e.source_ip:
            source_events[e.source_ip] += 1
            if (e.status and e.status >= 400) or e.action in ("login_failed", "sudo_failed") or e.level in ("ERROR", "CRITICAL", "FATAL"):
                source_errors[e.source_ip] += 1

    for a in alerts:
        source_alerts[a.source] += 1
        source_score[a.source] += SEVERITY_WEIGHT.get(a.severity, 1) * max(1, min(a.count, 10) // 2)
        prev = source_max_sev.get(a.source, "info")
        if SEVERITY_ORDER.get(a.severity, 0) > SEVERITY_ORDER.get(prev, 0):
            source_max_sev[a.source] = a.severity

    all_sources = sorted(
        set(source_events.keys()) | set(source_alerts.keys()),
        key=lambda s: (-source_score[s], -source_alerts[s], -source_events[s]),
    )
    top_sources = [
        {
            "source": s,
            "events": source_events[s],
            "errors": source_errors[s],
            "alerts": source_alerts[s],
            "risk_score": min(100, source_score[s]),
            "max_severity": source_max_sev.get(s, "info"),
        }
        for s in all_sources[:20]
    ]

    # Build timeline buckets (by minute or hour depending on span)
    timed_events = [e for e in events if e.timestamp is not None]
    timeline: List[Dict[str, Any]] = []
    if timed_events:
        min_ts = min(e.timestamp for e in timed_events)  # type: ignore[type-var]
        max_ts = max(e.timestamp for e in timed_events)  # type: ignore[type-var]
        span_seconds = max(1.0, (max_ts - min_ts).total_seconds())
        bucket_fmt = "%H:%M" if span_seconds <= 6 * 3600 else ("%m-%d %H:00" if span_seconds <= 7 * 86400 else "%Y-%m-%d")

        bucket_total: Counter[str] = Counter()
        bucket_suspicious: Counter[str] = Counter()
        bucket_order: Dict[str, datetime] = {}

        for e in timed_events:
            label = e.timestamp.strftime(bucket_fmt)  # type: ignore[union-attr]
            bucket_total[label] += 1
            if label not in bucket_order:
                bucket_order[label] = e.timestamp  # type: ignore[assignment]
            is_susp = (
                e.action in ("login_failed", "sudo_failed")
                or (e.status is not None and e.status >= 400)
                or e.level in ("ERROR", "CRITICAL", "FATAL")
                or bool(e.path and (SENSITIVE_PATHS_RE.search(e.path) or PATH_TRAVERSAL_RE.search(e.path) or INJECTION_PATTERN_RE.search(e.path)))
            )
            if is_susp:
                bucket_suspicious[label] += 1

        for label in sorted(bucket_order.keys(), key=lambda k: bucket_order[k]):
            timeline.append(
                {
                    "bucket": label,
                    "total": bucket_total[label],
                    "suspicious": bucket_suspicious[label],
                }
            )

    severity_counts = Counter(a.severity for a in alerts)
    category_counts = Counter(a.category for a in alerts)
    total_errors = sum(
        1
        for e in events
        if (e.status is not None and e.status >= 400)
        or e.action in ("login_failed", "sudo_failed")
        or e.level in ("ERROR", "CRITICAL", "FATAL")
    )

    return {
        "summary": {
            "total_events": len(events),
            "parsed_events": len(events) - format_counts.get("unknown", 0),
            "total_alerts": len(alerts),
            "critical_alerts": severity_counts.get("critical", 0),
            "high_alerts": severity_counts.get("high", 0),
            "medium_alerts": severity_counts.get("medium", 0),
            "low_alerts": severity_counts.get("low", 0),
            "unique_sources": len({e.source_ip for e in events if e.source_ip}),
            "error_events": total_errors,
            "error_rate": round((total_errors / len(events)) * 100, 1) if events else 0.0,
            "format_counts": format_counts,
            "severity_counts": dict(severity_counts),
            "category_counts": dict(category_counts),
            "config": asdict(cfg),
        },
        "alerts": [asdict(a) for a in alerts],
        "top_sources": top_sources,
        "timeline": timeline,
        "rules": RULE_CATALOG,
        "events_preview": [e.to_dict() for e in events[:250]],
    }
