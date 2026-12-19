"""Single-origin HTTPS defense triage with coupled TLS/header risk analysis.

Usage:
    python3 lens.py example.com
    python3 lens.py example.com --json --fail-on high
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import http.client
import json
import re
import ssl
import sys
import time
from typing import Any, Mapping, Sequence

SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

HSTS_MIN_STRONG_SECONDS = 15_552_000  # 180 days
HSTS_RECOMMENDED_SECONDS = 31_536_000  # 1 year
SHORT_LIVED_CERT_MAX_DAYS = 100.0
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


@dataclass(frozen=True)
class CertInfo:
    not_after_ts: float
    days_remaining: float
    not_before_ts: float | None = None
    lifespan_days: float | None = None
    remaining_ratio: float | None = None
    subject_cn: str = ""
    issuer: str = ""
    san_count: int = 0


@dataclass(frozen=True)
class TlsSnapshot:
    protocol: str
    cipher_name: str
    cipher_bits: int | None
    cert: CertInfo


@dataclass(frozen=True)
class HttpSnapshot:
    method: str
    status: int
    headers: dict[str, list[str]]
    location: str | None = None
    used_get_fallback: bool = False


@dataclass(frozen=True)
class HstsPolicy:
    present: bool
    max_age: int | None = None
    include_subdomains: bool = False
    preload: bool = False
    disabled: bool = False
    invalid: bool = False
    duplicate: bool = False


@dataclass(frozen=True)
class CspPolicy:
    present: bool
    report_only_only: bool = False
    directives: dict[str, list[str]] = field(default_factory=dict)
    unsafe_script_tokens: tuple[str, ...] = ()
    has_frame_ancestors: bool = False


@dataclass(frozen=True)
class Finding:
    id: str
    severity: str
    category: str  # COUPLED | TLS | HEADER
    title: str
    detail: str
    action: str


@dataclass(frozen=True)
class RolloutPhase:
    phase: int
    title: str
    steps: list[str]


@dataclass(frozen=True)
class AssessmentReport:
    host: str
    port: int
    posture: str
    tls: TlsSnapshot
    http: HttpSnapshot
    findings: list[Finding]
    rollout_plan: list[RolloutPhase]


def normalize_host(raw_host: str) -> str:
    """Validate and normalize a single hostname (supports IDN -> Punycode)."""
    if not raw_host:
        raise ValueError("Provide a hostname only.")
    if any(c in raw_host for c in "/:@?#\\") or any(
        c.isspace() or ord(c) < 32 or ord(c) == 127 for c in raw_host
    ):
        raise ValueError("Provide a bare hostname without scheme, port, path, or spaces.")

    trimmed = raw_host[:-1] if raw_host.endswith(".") else raw_host
    if not trimmed:
        raise ValueError("Provide a valid hostname.")

    try:
        ascii_host = trimmed.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(f"Invalid internationalized hostname: {exc}") from exc

    if len(ascii_host) > 253:
        raise ValueError("Hostname exceeds 253 characters.")

    labels = ascii_host.split(".")
    if any(not LABEL_RE.match(label) for label in labels):
        raise ValueError("Hostname contains invalid DNS labels.")

    return ascii_host


def normalize_headers(
    headers: Mapping[str, Any] | Sequence[tuple[str, str]],
) -> dict[str, list[str]]:
    """Normalize HTTPMessage, dict, or header pairs to lowercase -> list[str]."""
    normalized: dict[str, list[str]] = {}
    if isinstance(headers, http.client.HTTPMessage):
        for key in headers.keys():
            lower = key.lower()
            if lower not in normalized:
                normalized[lower] = [v.strip() for v in headers.get_all(key, [])]
        return normalized

    if isinstance(headers, Mapping):
        for key, value in headers.items():
            lower = str(key).lower()
            if isinstance(value, (list, tuple)):
                normalized.setdefault(lower, []).extend(str(v).strip() for v in value)
            elif value is not None:
                normalized.setdefault(lower, []).append(str(value).strip())
        return normalized

    for key, value in headers:
        normalized.setdefault(str(key).lower(), []).append(str(value).strip())
    return normalized


def parse_hsts(values: Sequence[str]) -> HstsPolicy:
    """Parse Strict-Transport-Security header value(s) per RFC 6797."""
    non_empty = [v.strip() for v in values if v and v.strip()]
    if not non_empty:
        return HstsPolicy(present=False)

    duplicate = len(non_empty) > 1
    # RFC 6797 section 8.1: user agents process only the first valid header field.
    raw = non_empty[0]
    max_age: int | None = None
    include_subdomains = False
    preload = False

    for token in raw.split(";"):
        part = token.strip()
        if not part:
            continue
        lower = part.lower()
        if lower == "includesubdomains":
            include_subdomains = True
        elif lower == "preload":
            preload = True
        elif "=" in part:
            name, val = part.split("=", 1)
            if name.strip().lower() == "max-age":
                cleaned = val.strip().strip('"')
                if cleaned.isdigit():
                    max_age = int(cleaned)
                else:
                    return HstsPolicy(present=True, invalid=True, duplicate=duplicate)

    if max_age is None:
        return HstsPolicy(
            present=True,
            include_subdomains=include_subdomains,
            preload=preload,
            invalid=True,
            duplicate=duplicate,
        )

    return HstsPolicy(
        present=True,
        max_age=max_age,
        include_subdomains=include_subdomains,
        preload=preload,
        disabled=(max_age == 0),
        invalid=False,
        duplicate=duplicate,
    )


def parse_csp(
    enforcing_values: Sequence[str],
    report_only_values: Sequence[str] = (),
) -> CspPolicy:
    """Parse Content-Security-Policy directives and identify weak script rules."""
    enforcing = [v.strip() for v in enforcing_values if v and v.strip()]
    report_only = [v.strip() for v in report_only_values if v and v.strip()]

    if not enforcing:
        return CspPolicy(present=False, report_only_only=bool(report_only))

    directives: dict[str, list[str]] = {}
    for policy in enforcing:
        for raw_dir in policy.split(";"):
            parts = raw_dir.strip().split()
            if not parts:
                continue
            name = parts[0].lower()
            # Per CSP spec, duplicate directives inside one header are ignored (first wins),
            # while multiple headers apply intersection; recording first seen per directive
            # gives a conservative baseline without false positives.
            if name not in directives:
                directives[name] = [p.lower() for p in parts[1:]]

    script_sources = directives.get("script-src", directives.get("default-src", []))
    risky_tokens: list[str] = []
    for token in ("'unsafe-inline'", "'unsafe-eval'", "*"):
        if token in script_sources:
            risky_tokens.append(token)

    return CspPolicy(
        present=True,
        report_only_only=False,
        directives=directives,
        unsafe_script_tokens=tuple(risky_tokens),
        has_frame_ancestors="frame-ancestors" in directives,
    )


def classify_cert_urgency(cert: CertInfo) -> str:
    """Classify certificate expiry urgency using both remaining days and lifespan."""
    days = cert.days_remaining
    if days <= 0:
        return "EXPIRED"
    if days <= 7:
        return "IMMINENT"
    if days <= 30:
        if (
            cert.lifespan_days is not None
            and cert.lifespan_days <= SHORT_LIVED_CERT_MAX_DAYS
            and cert.remaining_ratio is not None
            and cert.remaining_ratio > 0.20
        ):
            return "AUTO_RENEWAL_WINDOW"
        return "EXPIRING_SOON"
    return "HEALTHY"


def _extract_dn_value(rdns: Sequence[Any], target_key: str) -> str:
    for rdn in rdns:
        for key, value in rdn:
            if key == target_key:
                return str(value)
    return ""


def build_cert_info(peercert: Mapping[str, Any], now: float | None = None) -> CertInfo:
    """Convert ssl.SSLSocket.getpeercert() dict into a structured CertInfo."""
    current_ts = time.time() if now is None else now
    if "notAfter" not in peercert:
        raise KeyError("Certificate is missing notAfter field.")

    not_after_ts = ssl.cert_time_to_seconds(peercert["notAfter"])
    days_remaining = (not_after_ts - current_ts) / 86400.0

    not_before_ts: float | None = None
    lifespan_days: float | None = None
    remaining_ratio: float | None = None
    if "notBefore" in peercert:
        not_before_ts = ssl.cert_time_to_seconds(peercert["notBefore"])
        span = (not_after_ts - not_before_ts) / 86400.0
        if span > 0:
            lifespan_days = span
            remaining_ratio = max(0.0, min(1.0, days_remaining / span))

    subject_cn = _extract_dn_value(peercert.get("subject", ()), "commonName")
    issuer_org = _extract_dn_value(peercert.get("issuer", ()), "organizationName")
    issuer_cn = _extract_dn_value(peercert.get("issuer", ()), "commonName")
    issuer = issuer_org or issuer_cn
    san_count = len(peercert.get("subjectAltName", ()))

    return CertInfo(
        not_after_ts=not_after_ts,
        days_remaining=days_remaining,
        not_before_ts=not_before_ts,
        lifespan_days=lifespan_days,
        remaining_ratio=remaining_ratio,
        subject_cn=subject_cn,
        issuer=issuer,
        san_count=san_count,
    )


def build_rollout_plan(
    findings: Sequence[Finding],
    cert_urgency: str,
    hsts: HstsPolicy,
    is_redirect: bool,
) -> list[RolloutPhase]:
    """Generate a dependency-ordered remediation path so changes do not cause outages."""
    finding_ids = {f.id for f in findings}
    phases: list[RolloutPhase] = []

    phase1_steps: list[str] = []
    if cert_urgency in ("EXPIRED", "IMMINENT", "EXPIRING_SOON"):
        phase1_steps.append(
            "Renew the TLS certificate and verify automated renewal (e.g., ACME) + expiry alerting."
        )
    elif cert_urgency == "AUTO_RENEWAL_WINDOW":
        phase1_steps.append(
            "Verify your short-lived certificate auto-renewal job is scheduled to run before day 14."
        )
    if "TLS-LEGACY-PROTOCOL" in finding_ids:
        phase1_steps.append(
            "Disable TLS 1.0/1.1 at the edge/load balancer and require TLS 1.2+ (prefer TLS 1.3)."
        )
    if phase1_steps:
        phases.append(
            RolloutPhase(
                phase=len(phases) + 1,
                title="Stabilize Transport & Prevent Lockout",
                steps=phase1_steps,
            )
        )

    phase2_steps: list[str] = []
    if (
        "COUPLED-RENEW-BEFORE-HSTS" in finding_ids
        or "HSTS-ABSENT" in finding_ids
        or "HSTS-DISABLED" in finding_ids
        or "HSTS-INVALID" in finding_ids
    ):
        phase2_steps.append(
            "Start with canary HSTS: Strict-Transport-Security: max-age=300 (5 min) after verifying HTTPS."
        )
        phase2_steps.append(
            "After monitoring for mixed-content or cert issues, ramp to max-age=31536000; includeSubDomains."
        )
    elif "HSTS-SHORT-MAX-AGE" in finding_ids:
        phase2_steps.append(
            f"Gradually increase HSTS max-age from {hsts.max_age}s to {HSTS_RECOMMENDED_SECONDS}s (1 year)."
        )
    elif "HSTS-NO-SUBDOMAINS" in finding_ids:
        phase2_steps.append(
            "Audit all subdomains for HTTPS readiness, then append includeSubDomains to HSTS."
        )
    if "HSTS-DUPLICATE" in finding_ids:
        phase2_steps.append(
            "Deduplicate Strict-Transport-Security headers between origin and CDN/proxy."
        )
    if phase2_steps:
        phases.append(
            RolloutPhase(
                phase=len(phases) + 1,
                title="Progressive HTTPS Enforcement (HSTS)",
                steps=phase2_steps,
            )
        )

    phase3_steps: list[str] = []
    if not is_redirect:
        if "XCTO-MISSING" in finding_ids:
            phase3_steps.append(
                "Add X-Content-Type-Options: nosniff (low risk, immediate MIME-sniffing protection)."
            )
        if "CSP-ABSENT" in finding_ids:
            phase3_steps.append(
                "Deploy Content-Security-Policy-Report-Only first to observe asset origins, then enforce."
            )
        elif "CSP-REPORT-ONLY" in finding_ids:
            phase3_steps.append(
                "Review CSP violation reports and promote Content-Security-Policy-Report-Only to enforcing."
            )
        elif "CSP-WEAK-SCRIPT" in finding_ids:
            phase3_steps.append(
                "Replace 'unsafe-inline'/'unsafe-eval'/wildcard in script-src with nonces or hashes."
            )
        if "CSP-NO-CLICKJACKING-GUARD" in finding_ids:
            phase3_steps.append(
                "Add frame-ancestors 'self' (or 'none') to CSP to prevent clickjacking."
            )
        if "REFERRER-POLICY-WEAK" in finding_ids:
            phase3_steps.append(
                "Set Referrer-Policy: strict-origin-when-cross-origin."
            )
    else:
        phase3_steps.append(
            "Re-run tls-risk-lens against the final redirect destination host/path to audit document headers."
        )

    if phase3_steps:
        phases.append(
            RolloutPhase(
                phase=len(phases) + 1,
                title="Harden Document Defenses",
                steps=phase3_steps,
            )
        )

    return phases


def assess(
    host: str,
    tls: TlsSnapshot,
    http_snap: HttpSnapshot,
    port: int = 443,
) -> AssessmentReport:
    """Evaluate coupled TLS certificate lifecycle and HTTP security header risks."""
    headers = normalize_headers(http_snap.headers)
    normalized_http = HttpSnapshot(
        method=http_snap.method,
        status=http_snap.status,
        headers=headers,
        location=http_snap.location or (headers.get("location", [None])[0]),
        used_get_fallback=http_snap.used_get_fallback,
    )

    findings: list[Finding] = []
    cert_urgency = classify_cert_urgency(tls.cert)
    hsts = parse_hsts(headers.get("strict-transport-security", []))
    csp = parse_csp(
        headers.get("content-security-policy", []),
        headers.get("content-security-policy-report-only", []),
    )
    is_redirect = 300 <= normalized_http.status < 400
    hsts_handled_by_coupling = False

    # 1. Cross-Layer Coupled Risk Analysis (Certificate Lifecycle x HSTS)
    strong_hsts = (
        hsts.present
        and not hsts.invalid
        and not hsts.disabled
        and hsts.max_age is not None
        and (hsts.max_age >= HSTS_MIN_STRONG_SECONDS or hsts.preload)
    )
    missing_or_disabled_hsts = (not hsts.present) or hsts.disabled

    if cert_urgency in ("EXPIRED", "IMMINENT", "EXPIRING_SOON") and strong_hsts:
        findings.append(
            Finding(
                id="COUPLED-HSTS-LOCKOUT",
                severity="CRITICAL",
                category="COUPLED",
                title="HSTS lockout hazard with expiring certificate",
                detail=(
                    f"Certificate expires in {tls.cert.days_remaining:.1f} days while HSTS "
                    f"(max-age={hsts.max_age}s) prevents users from bypassing TLS errors."
                ),
                action=(
                    "Renew the certificate immediately and confirm automated renewal before "
                    "expiry; a lapsed cert under long-lived HSTS causes a hard outage."
                ),
            )
        )
    elif cert_urgency in ("EXPIRED", "IMMINENT", "EXPIRING_SOON") and missing_or_disabled_hsts:
        hsts_handled_by_coupling = True
        severity = "CRITICAL" if cert_urgency in ("EXPIRED", "IMMINENT") else "HIGH"
        hsts_state = "explicitly disabled (max-age=0)" if hsts.disabled else "absent"
        findings.append(
            Finding(
                id="COUPLED-RENEW-BEFORE-HSTS",
                severity=severity,
                category="COUPLED",
                title="Renew certificate before enabling HSTS",
                detail=(
                    f"Certificate expires in {tls.cert.days_remaining:.1f} days and HSTS is "
                    f"{hsts_state}. Enabling long-lived HSTS before stabilizing renewal risks lockout."
                ),
                action=(
                    "First renew and automate the TLS certificate, then roll out HSTS in stages "
                    "(start with max-age=300)."
                ),
            )
        )
    elif cert_urgency == "EXPIRED":
        findings.append(
            Finding(
                id="TLS-CERT-EXPIRED",
                severity="CRITICAL",
                category="TLS",
                title="TLS certificate has expired",
                detail=f"Certificate expired {abs(tls.cert.days_remaining):.1f} days ago.",
                action="Issue and deploy a valid certificate immediately.",
            )
        )
    elif cert_urgency == "IMMINENT":
        findings.append(
            Finding(
                id="TLS-CERT-IMMINENT",
                severity="CRITICAL",
                category="TLS",
                title="TLS certificate expires within 7 days",
                detail=f"Only {tls.cert.days_remaining:.1f} days remain on the active certificate.",
                action="Renew the certificate urgently and check why auto-renewal has not fired.",
            )
        )
    elif cert_urgency == "EXPIRING_SOON":
        findings.append(
            Finding(
                id="TLS-CERT-EXPIRING",
                severity="HIGH",
                category="TLS",
                title="TLS certificate expires within 30 days",
                detail=f"Certificate expires in {tls.cert.days_remaining:.1f} days.",
                action="Schedule renewal and verify renewal automation.",
            )
        )
    elif cert_urgency == "AUTO_RENEWAL_WINDOW":
        findings.append(
            Finding(
                id="TLS-CERT-AUTO-WINDOW",
                severity="LOW",
                category="TLS",
                title="Short-lived certificate entering renewal window",
                detail=(
                    f"Certificate has {tls.cert.days_remaining:.1f} days left of a "
                    f"{tls.cert.lifespan_days:.0f}-day lifespan ({tls.cert.remaining_ratio:.0%} remaining)."
                ),
                action="Confirm automated renewal (e.g., ACME/certbot) is healthy; no panic needed yet.",
            )
        )

    # 2. TLS Protocol Check
    proto_upper = tls.protocol.upper()
    if proto_upper.startswith("SSL") or proto_upper in ("TLSV1", "TLSV1.0", "TLSV1.1"):
        findings.append(
            Finding(
                id="TLS-LEGACY-PROTOCOL",
                severity="HIGH",
                category="TLS",
                title=f"Deprecated TLS protocol negotiated ({tls.protocol})",
                detail="Legacy TLS versions (< 1.2) have known cryptographic weaknesses.",
                action="Enforce TLS 1.2 as minimum and enable TLS 1.3.",
            )
        )

    # 3. HSTS Semantic Checks (always evaluated on the origin, even on 3xx redirects)
    if not hsts_handled_by_coupling:
        if not hsts.present:
            findings.append(
                Finding(
                    id="HSTS-ABSENT",
                    severity="HIGH",
                    category="HEADER",
                    title="Strict-Transport-Security (HSTS) is absent",
                    detail="Browsers will not enforce HTTPS-only connections after the first visit.",
                    action="Roll out HSTS starting with max-age=300, then increase to 31536000.",
                )
            )
        elif hsts.invalid:
            findings.append(
                Finding(
                    id="HSTS-INVALID",
                    severity="HIGH",
                    category="HEADER",
                    title="HSTS header is malformed",
                    detail="Strict-Transport-Security lacks a valid non-negative integer max-age.",
                    action="Fix the header syntax, e.g., Strict-Transport-Security: max-age=31536000.",
                )
            )
        elif hsts.disabled:
            findings.append(
                Finding(
                    id="HSTS-DISABLED",
                    severity="HIGH",
                    category="HEADER",
                    title="HSTS is explicitly disabled (max-age=0)",
                    detail="max-age=0 instructs browsers to delete any cached HSTS policy for this host.",
                    action="Replace max-age=0 with a positive duration once HTTPS is stable.",
                )
            )
        elif hsts.max_age is not None and hsts.max_age < HSTS_MIN_STRONG_SECONDS:
            findings.append(
                Finding(
                    id="HSTS-SHORT-MAX-AGE",
                    severity="MEDIUM",
                    category="HEADER",
                    title=f"HSTS max-age is short ({hsts.max_age}s)",
                    detail="Short max-age is suitable for rollout testing but offers limited persistent protection.",
                    action=f"Increase max-age to at least {HSTS_RECOMMENDED_SECONDS} (1 year) once verified.",
                )
            )
        elif not hsts.include_subdomains:
            findings.append(
                Finding(
                    id="HSTS-NO-SUBDOMAINS",
                    severity="LOW",
                    category="HEADER",
                    title="HSTS does not cover subdomains",
                    detail="Missing includeSubDomains leaves sibling subdomains vulnerable to downgrade attacks.",
                    action="Ensure all subdomains support HTTPS, then add includeSubDomains.",
                )
            )

    if hsts.duplicate:
        findings.append(
            Finding(
                id="HSTS-DUPLICATE",
                severity="LOW",
                category="HEADER",
                title="Multiple Strict-Transport-Security headers sent",
                detail="Browsers only honor the first HSTS header; duplicates indicate proxy/origin drift.",
                action="Remove redundant HSTS headers so only a single authoritative policy is emitted.",
            )
        )

    # 4. Document-Layer Headers (redirect-aware to prevent false positives)
    if is_redirect:
        target = normalized_http.location or "(no Location header)"
        findings.append(
            Finding(
                id="HTTP-REDIRECT-SKIP",
                severity="INFO",
                category="HEADER",
                title=f"Origin returned HTTP {normalized_http.status} redirect",
                detail=(
                    f"Redirect target: {target}. Document headers (CSP, X-Content-Type-Options, "
                    "Referrer-Policy) were skipped here to avoid false positives; HSTS was still audited."
                ),
                action="Run a follow-up check on the canonical destination host/path.",
            )
        )
    else:
        # CSP
        if not csp.present and not csp.report_only_only:
            findings.append(
                Finding(
                    id="CSP-ABSENT",
                    severity="MEDIUM",
                    category="HEADER",
                    title="Content-Security-Policy (CSP) is absent",
                    detail="No enforcing or report-only CSP header was returned on the root response.",
                    action="Design a CSP using Content-Security-Policy-Report-Only first, then enforce.",
                )
            )
        elif csp.report_only_only:
            findings.append(
                Finding(
                    id="CSP-REPORT-ONLY",
                    severity="LOW",
                    category="HEADER",
                    title="CSP is in Report-Only mode",
                    detail="Content-Security-Policy-Report-Only logs violations but does not block attacks.",
                    action="Review reports and promote the policy to Content-Security-Policy.",
                )
            )
        else:
            if csp.unsafe_script_tokens:
                tokens = ", ".join(csp.unsafe_script_tokens)
                findings.append(
                    Finding(
                        id="CSP-WEAK-SCRIPT",
                        severity="MEDIUM",
                        category="HEADER",
                        title=f"CSP allows weak script execution ({tokens})",
                        detail="Permissive script-src/default-src tokens significantly weaken XSS protection.",
                        action="Migrate inline scripts to cryptographic nonces or SHA-256 hashes.",
                    )
                )
            has_xfo = len(headers.get("x-frame-options", [])) == 1 and headers["x-frame-options"][0].strip().lower() in ("deny", "sameorigin")
            if not csp.has_frame_ancestors and not has_xfo:
                findings.append(
                    Finding(
                        id="CSP-NO-CLICKJACKING-GUARD",
                        severity="LOW",
                        category="HEADER",
                        title="No clickjacking protection (frame-ancestors / X-Frame-Options)",
                        detail="Neither CSP frame-ancestors nor X-Frame-Options restricts framing.",
                        action="Add frame-ancestors 'self' (or 'none') to your CSP.",
                    )
                )

        # X-Content-Type-Options
        xcto_values = [v.lower() for v in headers.get("x-content-type-options", [])]
        if "nosniff" not in xcto_values:
            findings.append(
                Finding(
                    id="XCTO-MISSING",
                    severity="MEDIUM",
                    category="HEADER",
                    title="X-Content-Type-Options is not set to nosniff",
                    detail="Browsers may MIME-sniff responses away from the declared Content-Type.",
                    action="Set X-Content-Type-Options: nosniff on responses.",
                )
            )

        # Referrer-Policy
        ref_values = [v.lower() for v in headers.get("referrer-policy", [])]
        if not ref_values or any("unsafe-url" in v for v in ref_values):
            findings.append(
                Finding(
                    id="REFERRER-POLICY-WEAK",
                    severity="LOW",
                    category="HEADER",
                    title="Referrer-Policy is absent or unsafe",
                    detail="Full URLs (including sensitive path/query tokens) may leak to third-party origins.",
                    action="Set Referrer-Policy: strict-origin-when-cross-origin.",
                )
            )

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.id))
    posture = findings[0].severity if findings else "CLEAN"
    rollout_plan = build_rollout_plan(findings, cert_urgency, hsts, is_redirect)

    return AssessmentReport(
        host=host,
        port=port,
        posture=posture,
        tls=tls,
        http=normalized_http,
        findings=findings,
        rollout_plan=rollout_plan,
    )


def probe_origin(
    host: str,
    port: int = 443,
    path: str = "/",
    timeout: float = 8.0,
) -> tuple[TlsSnapshot, HttpSnapshot]:
    """Connect over TLS, inspect peer certificate & handshake, and probe HTTP headers."""
    context = ssl.create_default_context()
    conn = http.client.HTTPSConnection(host, port=port, timeout=timeout, context=context)
    try:
        conn.connect()
        sock = conn.sock
        if not isinstance(sock, ssl.SSLSocket):
            raise RuntimeError("Underlying socket did not establish a TLS session.")

        peercert = sock.getpeercert()
        if not peercert:
            raise ValueError("Peer did not present a verifiable certificate dictionary.")

        cert_info = build_cert_info(peercert)
        cipher = sock.cipher() or ("unknown", "", None)
        tls_snap = TlsSnapshot(
            protocol=sock.version() or "unknown",
            cipher_name=cipher[0],
            cipher_bits=cipher[2],
            cert=cert_info,
        )

        req_headers = {"User-Agent": "tls-risk-lens/2.0", "Accept": "*/*"}
        method = "HEAD"
        used_fallback = False

        conn.request("HEAD", path, headers=req_headers)
        response = conn.getresponse()
        response.read()  # Drain cleanly so the connection stays reusable.

        if response.status in (405, 501):
            method = "GET"
            used_fallback = True
            conn.request("GET", path, headers={**req_headers, "Range": "bytes=0-0"})
            response = conn.getresponse()
            response.read(1024)

        headers = normalize_headers(response.headers)
        location = headers.get("location", [None])[0]
        http_snap = HttpSnapshot(
            method=method,
            status=response.status,
            headers=headers,
            location=location,
            used_get_fallback=used_fallback,
        )
        return tls_snap, http_snap
    finally:
        conn.close()


def format_text_report(report: AssessmentReport) -> str:
    """Render a concise, structured terminal report."""
    lines: list[str] = []
    cert = report.tls.cert
    target = f"{report.host}:{report.port}" if report.port != 443 else report.host
    method_note = (
        f"{report.http.method} (fallback from HEAD)"
        if report.http.used_get_fallback
        else report.http.method
    )
    lifespan_str = (
        f" / {cert.lifespan_days:.0f}d lifespan" if cert.lifespan_days is not None else ""
    )
    lines.append(f"TLS Risk Lens — {target}  [Posture: {report.posture}]")
    lines.append(
        f"  Transport : {report.tls.protocol} ({report.tls.cipher_name}) | "
        f"Cert expires in {cert.days_remaining:.1f}d{lifespan_str}"
    )
    if cert.issuer:
        lines.append(
            f"  Cert Meta : Issuer={cert.issuer} | CN={cert.subject_cn or '-'} | SANs={cert.san_count}"
        )
    lines.append(f"  HTTP Probe: {method_note} -> HTTP {report.http.status}")

    lines.append("\nFindings:")
    if not report.findings:
        lines.append("  [CLEAN] No issues detected within this single-origin baseline.")
    else:
        for f in report.findings:
            lines.append(f"  [{f.severity}] ({f.category}/{f.id}) {f.title}")
            lines.append(f"      Why : {f.detail}")
            lines.append(f"      Next: {f.action}")

    if report.rollout_plan:
        lines.append("\nRecommended Remediation Path:")
        for phase in report.rollout_plan:
            lines.append(f"  Phase {phase.phase} — {phase.title}")
            for step in phase.steps:
                lines.append(f"    - {step}")

    lines.append(
        "\nScope: Single-origin non-redirecting triage; does not inspect full page DOM, "
        "subdomains, or OCSP/CRL revocation."
    )
    return "\n".join(lines)


def report_to_json(report: AssessmentReport) -> str:
    return json.dumps(asdict(report), ensure_ascii=False, indent=2)


def should_fail(findings: Sequence[Finding], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = SEVERITY_ORDER[fail_on.upper()]
    return any(SEVERITY_ORDER[f.severity] >= threshold for f in findings)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Single-origin HTTPS defense triage combining TLS lifecycle and security headers."
    )
    parser.add_argument("host", help="Single hostname, without scheme or port (e.g. example.com)")
    parser.add_argument("--port", type=int, default=443, help="HTTPS port (default: 443)")
    parser.add_argument("--path", default="/", help="Request path (default: /)")
    parser.add_argument("--timeout", type=float, default=8.0, help="Network timeout in seconds")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="none",
        help="Return exit code 2 if any finding meets or exceeds this severity (CI mode)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        host = normalize_host(args.host)
    except ValueError as exc:
        parser.error(str(exc))

    if not (1 <= args.port <= 65535):
        parser.error("Port must be between 1 and 65535.")
    if not args.path.startswith("/"):
        parser.error("Path must start with '/'.")

    try:
        tls_snap, http_snap = probe_origin(
            host=host,
            port=args.port,
            path=args.path,
            timeout=args.timeout,
        )
    except ssl.SSLCertVerificationError as exc:
        print(
            f"TLS verification failed for {host}:{args.port}: {exc.verify_message} "
            f"(code {exc.verify_code})",
            file=sys.stderr,
        )
        return 1
    except (OSError, http.client.HTTPException, KeyError, ValueError, RuntimeError) as exc:
        print(f"Check failed for {host}:{args.port}: {exc}", file=sys.stderr)
        return 1

    report = assess(host=host, tls=tls_snap, http_snap=http_snap, port=args.port)
    if args.json:
        print(report_to_json(report))
    else:
        print(format_text_report(report))

    return 2 if should_fail(report.findings, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
