"""Unit tests for tls-risk-lens (zero third-party dependencies, stdlib unittest)."""

from __future__ import annotations

import json
import unittest
from unittest import mock

import lens


def make_tls(
    days_remaining: float = 60.0,
    lifespan_days: float | None = 365.0,
    protocol: str = "TLSv1.3",
    cipher_name: str = "TLS_AES_256_GCM_SHA384",
    cipher_bits: int = 256,
) -> lens.TlsSnapshot:
    remaining_ratio = (
        max(0.0, min(1.0, days_remaining / lifespan_days))
        if lifespan_days and lifespan_days > 0
        else None
    )
    cert = lens.CertInfo(
        not_after_ts=1_900_000_000.0,
        days_remaining=days_remaining,
        lifespan_days=lifespan_days,
        remaining_ratio=remaining_ratio,
        subject_cn="example.com",
        issuer="Example CA",
        san_count=2,
    )
    return lens.TlsSnapshot(
        protocol=protocol,
        cipher_name=cipher_name,
        cipher_bits=cipher_bits,
        cert=cert,
    )


def make_http(
    headers: dict[str, object] | None = None,
    status: int = 200,
    method: str = "HEAD",
    location: str | None = None,
) -> lens.HttpSnapshot:
    return lens.HttpSnapshot(
        method=method,
        status=status,
        headers=lens.normalize_headers(headers or {}),
        location=location,
    )


class TestHostValidation(unittest.TestCase):
    def test_valid_hosts_and_idn(self) -> None:
        self.assertEqual(lens.normalize_host("Example.COM."), "example.com")
        self.assertEqual(lens.normalize_host("sub-1.example.org"), "sub-1.example.org")
        self.assertEqual(lens.normalize_host("例え.jp"), "xn--r8jz45g.jp")

    def test_invalid_hosts_rejected(self) -> None:
        for bad in (
            "",
            "https://example.com",
            "example.com:443",
            "example.com/path",
            "user@example.com",
            "bad host.com",
            "example.com\r\nX-Injected: 1",
            "-leading-hyphen.com",
            "double..dot.com",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    lens.normalize_host(bad)


class TestHeaderParsers(unittest.TestCase):
    def test_hsts_max_age_zero_is_disabled(self) -> None:
        policy = lens.parse_hsts(["max-age=0; includeSubDomains"])
        self.assertTrue(policy.present)
        self.assertTrue(policy.disabled)
        self.assertEqual(policy.max_age, 0)

    def test_hsts_duplicate_and_strong(self) -> None:
        policy = lens.parse_hsts([
            "max-age=31536000; includeSubDomains; preload",
            "max-age=600",
        ])
        self.assertTrue(policy.duplicate)
        self.assertEqual(policy.max_age, 31536000)
        self.assertTrue(policy.include_subdomains)
        self.assertTrue(policy.preload)

    def test_hsts_malformed(self) -> None:
        self.assertTrue(lens.parse_hsts(["includeSubDomains"]).invalid)
        self.assertTrue(lens.parse_hsts(["max-age=-10"]).invalid)

    def test_csp_parsing(self) -> None:
        weak = lens.parse_csp(["default-src 'self'; script-src 'self' 'unsafe-inline'"])
        self.assertTrue(weak.present)
        self.assertEqual(weak.unsafe_script_tokens, ("'unsafe-inline'",))
        self.assertFalse(weak.has_frame_ancestors)

        ro = lens.parse_csp([], ["default-src 'self'"])
        self.assertFalse(ro.present)
        self.assertTrue(ro.report_only_only)


class TestCoupledRiskEngine(unittest.TestCase):
    def test_hsts_lockout_hazard_is_critical(self) -> None:
        report = lens.assess(
            "example.com",
            make_tls(days_remaining=5.0, lifespan_days=365.0),
            make_http({
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
            }),
        )
        ids = [f.id for f in report.findings]
        self.assertIn("COUPLED-HSTS-LOCKOUT", ids)
        self.assertEqual(report.posture, "CRITICAL")
        self.assertEqual(report.rollout_plan[0].title, "Stabilize Transport & Prevent Lockout")

    def test_expiring_cert_without_hsts_has_no_duplicate_hsts_finding(self) -> None:
        report = lens.assess(
            "example.com",
            make_tls(days_remaining=15.0, lifespan_days=365.0),
            make_http({
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            }),
        )
        ids = [f.id for f in report.findings]
        self.assertIn("COUPLED-RENEW-BEFORE-HSTS", ids)
        self.assertNotIn("HSTS-ABSENT", ids)
        self.assertEqual(len(ids), 1)

    def test_short_lived_acme_cert_adaptive_window(self) -> None:
        # 24 days remaining on a 90-day ACME cert (~26.7%) should be LOW auto-renewal check, not HIGH panic.
        report = lens.assess(
            "example.com",
            make_tls(days_remaining=24.0, lifespan_days=90.0),
            make_http({
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                "x-content-type-options": "NOSNIFF",
                "referrer-policy": "strict-origin-when-cross-origin",
            }),
        )
        ids = [f.id for f in report.findings]
        self.assertEqual(ids, ["TLS-CERT-AUTO-WINDOW"])
        self.assertEqual(report.posture, "LOW")

    def test_redirect_skips_document_headers_but_checks_hsts(self) -> None:
        report = lens.assess(
            "example.com",
            make_tls(days_remaining=120.0),
            make_http(
                headers={"Location": "https://www.example.com/"},
                status=301,
            ),
        )
        ids = [f.id for f in report.findings]
        self.assertIn("HSTS-ABSENT", ids)
        self.assertIn("HTTP-REDIRECT-SKIP", ids)
        self.assertNotIn("CSP-ABSENT", ids)
        self.assertNotIn("XCTO-MISSING", ids)

    def test_case_insensitive_plain_dict_headers_clean_site(self) -> None:
        report = lens.assess(
            "example.com",
            make_tls(days_remaining=120.0),
            make_http({
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin",
            }),
        )
        self.assertEqual(report.findings, [])
        self.assertEqual(report.posture, "CLEAN")
        self.assertEqual(report.rollout_plan, [])

    def test_legacy_tls_and_disabled_hsts(self) -> None:
        report = lens.assess(
            "legacy.example",
            make_tls(days_remaining=120.0, protocol="TLSv1.1"),
            make_http({"Strict-Transport-Security": "max-age=0"}),
        )
        ids = [f.id for f in report.findings]
        self.assertIn("TLS-LEGACY-PROTOCOL", ids)
        self.assertIn("HSTS-DISABLED", ids)


class TestCliAndSerialization(unittest.TestCase):
    def test_json_output_and_ci_exit_code(self) -> None:
        tls_snap = make_tls(days_remaining=10.0, lifespan_days=365.0)
        http_snap = make_http({})

        with mock.patch.object(lens, "probe_origin", return_value=(tls_snap, http_snap)):
            with mock.patch("sys.stdout") as fake_out:
                buffer: list[str] = []
                fake_out.write.side_effect = buffer.append
                exit_code = lens.main(["example.com", "--json", "--fail-on", "high"])

        self.assertEqual(exit_code, 2)
        payload = json.loads("".join(buffer))
        self.assertEqual(payload["host"], "example.com")
        self.assertEqual(payload["posture"], "HIGH")
        self.assertTrue(any(f["id"] == "COUPLED-RENEW-BEFORE-HSTS" for f in payload["findings"]))


class TestFrameOptions(unittest.TestCase):
    def test_xfo_protection_requires_a_valid_value(self) -> None:
        for value, missing in (("DENY", False), ("sameorigin", False), ("garbage", True), ("ALLOW-FROM https://example.com", True), ("", True)):
            with self.subTest(value=value):
                report = lens.assess("example.com", make_tls(days_remaining=120.0), make_http({"Content-Security-Policy": "default-src 'self'", "X-Frame-Options": value}))
                ids = [f.id for f in report.findings]
                self.assertEqual(missing, "CSP-NO-CLICKJACKING-GUARD" in ids)


if __name__ == "__main__":
    unittest.main()
