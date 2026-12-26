"""Tests for crawler.stealth_detection_response (stdlib unittest only)."""

from __future__ import annotations

import os
import random
import sys
import time
import unittest
from email.utils import formatdate
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crawler.stealth_detection_response import (  # noqa: E402
    BLOCK_KINDS,
    FORBIDDEN_ACTIONS,
    BlockSignal,
    DetectionGuard,
    DetectionPolicy,
    GuardrailViolation,
    Guardrails,
    PolicyDecision,
    apply_to_limiter,
    detect_block,
    evaluate_response,
    parse_retry_after,
    penalize_proxy,
)

LONG_TEXT = "<p>" + ("This is a normal article paragraph with plenty of words. " * 40) + "</p>"


def page(title: str = "Example", body: str = LONG_TEXT, head: str = "") -> str:
    return (
        "<!doctype html><html><head><title>"
        + title
        + "</title>"
        + head
        + "</head><body>"
        + body
        + "</body></html>"
    )


def html_headers(**extra: str) -> dict[str, str]:
    headers = {"content-type": "text/html; charset=utf-8"}
    headers.update(extra)
    return headers


def signal(kind: str, status: int | None = None, retry_after: float | None = None) -> BlockSignal:
    return BlockSignal(kind=kind, status=status, retry_after=retry_after)


class DetectCleanTests(unittest.TestCase):
    def test_clean_200_is_none(self):
        sig = detect_block(200, html_headers(), page())
        self.assertEqual(sig.kind, "none")
        self.assertFalse(sig.is_block)
        self.assertFalse(sig.is_error)
        self.assertIsNone(sig.error_code)
        self.assertEqual(sig.evidence, ())

    def test_clean_404_is_not_a_block(self):
        sig = detect_block(404, html_headers(), page("Not Found", "<p>Not Found</p>"))
        self.assertEqual(sig.kind, "none")

    def test_redirect_and_no_content_are_none(self):
        self.assertEqual(detect_block(301, {"location": "/x"}, b"").kind, "none")
        self.assertEqual(detect_block(204, {}, b"").kind, "none")

    def test_none_status_is_none(self):
        sig = detect_block(None, {}, b"")
        self.assertEqual(sig.kind, "none")

    def test_normal_contact_page_with_recaptcha_is_not_flagged(self):
        body = (
            LONG_TEXT
            + '<form><div class="g-recaptcha" data-sitekey="abc"></div>'
            + '<input type="password" name="pw"></form>'
        )
        sig = detect_block(200, html_headers(), page("Contact us", body))
        self.assertEqual(sig.kind, "none")

    def test_normal_page_with_px_script_is_not_flagged(self):
        body = LONG_TEXT + "<script>window._pxAppId = 'PX123';</script>"
        sig = detect_block(200, html_headers(), page("Home", body))
        self.assertEqual(sig.kind, "none")

    def test_normal_page_with_akamai_sensor_is_not_flagged(self):
        body = LONG_TEXT + "<script>bmak.sensor_data = {};</script>"
        sig = detect_block(200, html_headers(), page("Home", body))
        self.assertEqual(sig.kind, "none")

    def test_normal_article_about_404_is_not_flagged(self):
        body = LONG_TEXT + "<p>When a server returns a page not found error, it may be a 404.</p>"
        sig = detect_block(200, html_headers(), page("How to fix 404 errors", body))
        self.assertEqual(sig.kind, "none")

    def test_normal_article_about_cloudflare_is_not_flagged(self):
        body = LONG_TEXT + "<p>Cloudflare and captcha vendors protect many sites.</p>"
        sig = detect_block(200, html_headers(), page("How Cloudflare works", body))
        self.assertEqual(sig.kind, "none")


class DetectStatusTests(unittest.TestCase):
    def test_403_plain_is_generic_waf_block(self):
        sig = detect_block(403, html_headers(), page("Forbidden", "<p>Forbidden</p>"))
        self.assertEqual(sig.kind, "waf_block")
        self.assertEqual(sig.provider, "generic")
        self.assertTrue(sig.is_block)
        self.assertEqual(sig.error_code, "blocked_waf")

    def test_429_is_rate_limit(self):
        sig = detect_block(429, {"retry-after": "120"}, b"slow down")
        self.assertEqual(sig.kind, "rate_limit")
        self.assertEqual(sig.retry_after, 120.0)
        self.assertTrue(sig.retryable)
        self.assertEqual(sig.error_code, "rate_limited")

    def test_429_http_date_retry_after(self):
        future = formatdate(time.time() + 60, usegmt=True)
        sig = detect_block(429, {"retry-after": future}, b"")
        self.assertEqual(sig.kind, "rate_limit")
        self.assertIsNotNone(sig.retry_after)
        self.assertGreater(sig.retry_after, 30.0)
        self.assertLessEqual(sig.retry_after, 70.0)

    def test_503_plain_is_unavailable(self):
        sig = detect_block(503, {}, b"Service Unavailable")
        self.assertEqual(sig.kind, "unavailable")
        self.assertTrue(sig.retryable)
        self.assertEqual(sig.error_code, "http_503")

    def test_5xx_variants(self):
        for status in (500, 502, 504):
            sig = detect_block(status, {}, b"")
            self.assertEqual(sig.kind, "unavailable")
            self.assertEqual(sig.error_code, f"http_{status}")

    def test_401_and_407_are_auth_walls(self):
        for status in (401, 407):
            sig = detect_block(status, {}, b"")
            self.assertEqual(sig.kind, "auth_wall")
            self.assertEqual(sig.error_code, "auth_wall")

    def test_451_and_999_are_waf_blocks(self):
        self.assertEqual(detect_block(451, {}, b"").kind, "waf_block")
        self.assertEqual(detect_block(999, {}, b"").kind, "waf_block")

    def test_202_without_markers_is_none(self):
        self.assertEqual(detect_block(202, {}, b"").kind, "none")


class DetectCloudflareTests(unittest.TestCase):
    def test_cf_mitigated_header_on_403(self):
        sig = detect_block(403, {"cf-mitigated": "challenge"}, b"")
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "cloudflare")
        self.assertEqual(sig.technique, "javascript")
        self.assertEqual(sig.confidence, 1.0)
        self.assertEqual(sig.error_code, "blocked_challenge")

    def test_cf_mitigated_header_on_503_and_200(self):
        for status in (503, 200):
            sig = detect_block(status, {"cf-mitigated": "challenge"}, b"")
            self.assertEqual(sig.kind, "challenge")
            self.assertEqual(sig.provider, "cloudflare")

    def test_attention_required_is_waf_block(self):
        sig = detect_block(
            403,
            html_headers(),
            page("Attention Required! | Cloudflare", "<p>Sorry, you have been blocked</p>"),
        )
        self.assertEqual(sig.kind, "waf_block")
        self.assertEqual(sig.provider, "cloudflare")

    def test_used_cloudflare_to_restrict_access(self):
        body = "<p>Sorry, you have been blocked. This website is using a security service. used Cloudflare to restrict access</p>"
        sig = detect_block(403, html_headers(), page("Blocked", body))
        self.assertEqual(sig.kind, "waf_block")
        self.assertEqual(sig.provider, "cloudflare")

    def test_block_headline_marker(self):
        body = '<div data-translate="block_headline">Sorry</div>'
        sig = detect_block(403, html_headers(), page("Blocked", body))
        self.assertEqual(sig.kind, "waf_block")
        self.assertEqual(sig.provider, "cloudflare")

    def test_error_1020(self):
        sig = detect_block(403, html_headers(), page("Access denied", "<p>Error 1020</p>"))
        self.assertEqual(sig.kind, "waf_block")
        self.assertEqual(sig.provider, "cloudflare")

    def test_cf_chl_opt_on_503(self):
        body = "<script>window._cf_chl_opt = {cvId: '3'};</script>"
        sig = detect_block(503, html_headers(), page("Just a moment...", body))
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "cloudflare")

    def test_cf_chl_opt_on_200_even_with_plain_title(self):
        body = "<script>window._cf_chl_opt = {cvId: '3'};</script>"
        sig = detect_block(200, html_headers(), page("Home", body))
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "cloudflare")

    def test_just_a_moment_with_challenge_platform(self):
        body = '<script src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script>'
        sig = detect_block(200, html_headers(), page("Just a moment...", body))
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "cloudflare")

    def test_checking_your_browser(self):
        body = "<p>Checking your browser before accessing example.com.</p>"
        sig = detect_block(503, html_headers(), page("Please wait", body))
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "cloudflare")

    def test_turnstile_on_challenge_page(self):
        body = '<div class="cf-turnstile"></div><p>Verify you are human</p>'
        sig = detect_block(200, html_headers(), page("Just a moment...", body))
        self.assertEqual(sig.kind, "captcha")
        self.assertEqual(sig.provider, "turnstile")

    def test_turnstile_on_403(self):
        body = '<div class="cf-turnstile"></div>'
        sig = detect_block(403, html_headers(), page("Blocked", body))
        self.assertEqual(sig.kind, "captcha")
        self.assertEqual(sig.provider, "turnstile")

    def test_turnstile_on_normal_login_page_not_flagged(self):
        body = LONG_TEXT + '<div class="cf-turnstile"></div>'
        sig = detect_block(200, html_headers(), page("Login", body))
        self.assertEqual(sig.kind, "none")


class DetectAkamaiTests(unittest.TestCase):
    def test_access_denied_with_reference(self):
        body = "<p>Reference #18.abc12345.1700000000.1234abcd</p>"
        sig = detect_block(403, html_headers(), page("Access Denied", body))
        self.assertEqual(sig.kind, "waf_block")
        self.assertEqual(sig.provider, "akamai")

    def test_akamai_ghost_server_on_403(self):
        sig = detect_block(403, {"server": "AkamaiGHost"}, b"")
        self.assertEqual(sig.kind, "waf_block")
        self.assertEqual(sig.provider, "akamai")

    def test_akamai_ghost_server_on_200_is_not_flagged(self):
        sig = detect_block(200, html_headers(server="AkamaiGHost"), page())
        self.assertEqual(sig.kind, "none")

    def test_akamai_cache_status_error(self):
        sig = detect_block(403, {"akamai-cache-status": "Error from child"}, b"")
        self.assertEqual(sig.kind, "waf_block")
        self.assertEqual(sig.provider, "akamai")

    def test_abck_cookie_on_403(self):
        sig = detect_block(403, {"set-cookie": "_abck=ABC; path=/; secure"}, b"")
        self.assertEqual(sig.kind, "waf_block")
        self.assertEqual(sig.provider, "akamai")

    def test_bmak_sensor_on_403(self):
        body = "<script>bmak.sensor_data = {};</script>"
        sig = detect_block(403, html_headers(), page("Access Denied", body))
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "akamai")


class DetectOtherVendorTests(unittest.TestCase):
    def test_perimeterx_header(self):
        sig = detect_block(403, {"x-px-authorization": "1"}, b"")
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "perimeterx")

    def test_perimeterx_body(self):
        body = "<script>window._pxAppId='PX1'; window._pxAction='captcha';</script>"
        sig = detect_block(403, html_headers(), page("Access Denied", body))
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "perimeterx")

    def test_perimeterx_captcha_page(self):
        body = "<script>window._pxAppId='PX1';</script><div id='px-captcha'></div>"
        sig = detect_block(200, html_headers(), page("Robot or human?", body))
        self.assertEqual(sig.kind, "captcha")
        self.assertEqual(sig.provider, "perimeterx")

    def test_datadome_header(self):
        sig = detect_block(403, {"x-datadome": "blocked"}, b"")
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "datadome")

    def test_datadome_protected_header_is_not_a_block(self):
        sig = detect_block(200, html_headers(**{"x-datadome": "protected"}), page())
        self.assertEqual(sig.kind, "none")

    def test_datadome_captcha_delivery(self):
        body = '<iframe src="https://geo.captcha-delivery.com/captcha/"></iframe>'
        sig = detect_block(403, html_headers(), page("Blocked", body))
        self.assertEqual(sig.kind, "captcha")
        self.assertEqual(sig.provider, "datadome")

    def test_imperva_headers(self):
        sig = detect_block(403, {"x-cdn": "Incapsula", "x-iinfo": "1-2-3"}, b"")
        self.assertEqual(sig.kind, "waf_block")
        self.assertEqual(sig.provider, "imperva")

    def test_imperva_resource(self):
        body = '<script src="/_Incapsula_Resource?SWJIYLWA=719d34d31c8e3a6e6fffd425f7e032f3"></script>'
        sig = detect_block(403, html_headers(), page("Request unsuccessful", body))
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "imperva")

    def test_kasada_header_and_body(self):
        sig = detect_block(403, {"x-kasada": "1"}, b"")
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "kasada")
        sig2 = detect_block(403, html_headers(), page("Blocked", "<script>window.__kasada=1;</script>"))
        self.assertEqual(sig2.kind, "challenge")
        self.assertEqual(sig2.provider, "kasada")

    def test_aws_waf_headers(self):
        sig = detect_block(403, {"x-amzn-waf-action": "challenge"}, b"")
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "aws_waf")
        sig2 = detect_block(403, {"x-amzn-waf-action": "captcha"}, b"")
        self.assertEqual(sig2.kind, "captcha")
        self.assertEqual(sig2.provider, "aws_waf")
        sig3 = detect_block(200, html_headers(**{"x-amzn-waf-action": "allow"}), page())
        self.assertEqual(sig3.kind, "none")

    def test_aws_waf_body(self):
        body = "<script>window.gokuProps = {};</script>"
        sig = detect_block(202, html_headers(), page("Blocked", body))
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "aws_waf")

    def test_sucuri(self):
        sig = detect_block(403, html_headers(), page("Blocked", "<p>Sucuri Website Firewall</p>"))
        self.assertEqual(sig.kind, "waf_block")
        self.assertEqual(sig.provider, "sucuri")

    def test_f5_rejected_and_captcha(self):
        body = "<p>The requested URL was rejected. Please consult with your administrator. Your support ID is: 12345678</p>"
        sig = detect_block(200, html_headers(), page("Request Rejected", body))
        self.assertEqual(sig.kind, "waf_block")
        self.assertEqual(sig.provider, "f5")
        sig2 = detect_block(200, html_headers(), page("Blocked", "<p>What code is in the image?</p>"))
        self.assertEqual(sig2.kind, "captcha")
        self.assertEqual(sig2.provider, "f5")

    def test_anubis_imunify_ddos_guard_litespeed_myra_reblaze(self):
        cases = [
            ("anubis", "challenge", '<script id="anubis_challenge"></script>'),
            ("imunify360", "challenge", "<p>Please wait while your request is being verified</p>"),
            ("ddos_guard", "challenge", '<script src="/.well-known/ddos-guard/js-challenge/x.js"></script>'),
            ("litespeed", "captcha", '<form id="lsrecaptcha-form"></form>'),
            ("myra", "challenge", '<script src="/x-myracloud-0123456789abcdef0123456789abcdef/x.js"></script>'),
            ("reblaze", "waf_block", "<p>Protected by Reblaze</p>"),
        ]
        for provider, kind, body in cases:
            with self.subTest(provider=provider):
                sig = detect_block(200, html_headers(), page("Blocked", body))
                self.assertEqual(sig.kind, kind)
                self.assertEqual(sig.provider, provider)

    def test_shape_header(self):
        sig = detect_block(403, {"x-abcdefgh-a": "1"}, b"")
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "shape")

    def test_cheq_body(self):
        sig = detect_block(403, html_headers(), page("Blocked", "<script>CheqSdk.init()</script>"))
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "cheq")

    def test_captcha_vendors_on_403(self):
        cases = [
            ("recaptcha", '<div class="g-recaptcha"></div>'),
            ("hcaptcha", '<div class="h-captcha"></div>'),
            ("funcaptcha", '<script src="https://cdn.arkoselabs.com/fc/fc.js"></script>'),
            ("geetest", '<script src="https://static.geetest.com/gt.js"></script>'),
        ]
        for provider, body in cases:
            with self.subTest(provider=provider):
                sig = detect_block(403, html_headers(), page("Blocked", body))
                self.assertEqual(sig.kind, "captcha")
                self.assertEqual(sig.provider, provider)

    def test_captcha_vendor_on_200_requires_human_phrase(self):
        sig = detect_block(
            200,
            html_headers(),
            page("Verify you are human", '<div class="g-recaptcha"></div>'),
        )
        self.assertEqual(sig.kind, "captcha")
        self.assertEqual(sig.provider, "recaptcha")
        sig2 = detect_block(
            200,
            html_headers(),
            page("Attention Required", '<div class="h-captcha"></div>'),
        )
        self.assertEqual(sig2.kind, "captcha")
        self.assertEqual(sig2.provider, "hcaptcha")


class DetectAuthAndSoft404Tests(unittest.TestCase):
    def test_login_page_is_auth_wall(self):
        body = '<form><input name="user"><input type="password" name="pw"></form>'
        sig = detect_block(200, html_headers(), page("Sign in", body))
        self.assertEqual(sig.kind, "auth_wall")
        self.assertEqual(sig.error_code, "auth_wall")

    def test_paywall_teaser_is_auth_wall(self):
        body = "<p>Subscribe to continue reading this article.</p>"
        sig = detect_block(200, html_headers(), page("Article", body))
        self.assertEqual(sig.kind, "auth_wall")

    def test_long_article_with_subscriber_footer_is_not_auth_wall(self):
        body = LONG_TEXT + "<footer>Already a subscriber? Sign in</footer>"
        sig = detect_block(200, html_headers(), page("A long article", body))
        self.assertEqual(sig.kind, "none")

    def test_soft_404_title(self):
        sig = detect_block(200, html_headers(), page("Page not found", "<p>Sorry, we couldn't find that page.</p>"))
        self.assertEqual(sig.kind, "soft_404")
        self.assertFalse(sig.is_block)
        self.assertTrue(sig.is_soft_404)
        self.assertEqual(sig.error_code, "soft_404")

    def test_soft_404_variants(self):
        for title in ("404", "404 Not Found", "Error 404", "Page not found | Example", "Oops! That page can't be found."):
            with self.subTest(title=title):
                sig = detect_block(200, html_headers(), page(title, "<p>Sorry.</p>"))
                self.assertEqual(sig.kind, "soft_404")

    def test_soft_404_h1(self):
        sig = detect_block(200, html_headers(), page("Example", "<h1>404</h1><p>Page not found</p>"))
        self.assertEqual(sig.kind, "soft_404")

    def test_soft_404_plain_text(self):
        sig = detect_block(200, {"content-type": "text/plain"}, b"Not Found")
        self.assertEqual(sig.kind, "soft_404")

    def test_json_not_found_is_not_soft_404(self):
        sig = detect_block(200, {"content-type": "application/json"}, b'{"error": "not found"}')
        self.assertEqual(sig.kind, "none")


class DetectInputRobustnessTests(unittest.TestCase):
    def test_uppercase_header_names(self):
        sig = detect_block(403, {"CF-Mitigated": "challenge"}, b"")
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(sig.provider, "cloudflare")

    def test_header_list_of_tuples(self):
        sig = detect_block(403, [("CF-Mitigated", "challenge")], b"")
        self.assertEqual(sig.kind, "challenge")

    def test_header_list_values(self):
        sig = detect_block(403, {"set-cookie": ["a=1", "_abck=XYZ; path=/"]}, b"")
        self.assertEqual(sig.kind, "waf_block")
        self.assertEqual(sig.provider, "akamai")

    def test_bytes_and_str_body(self):
        body = "<title>Just a moment...</title><script>window._cf_chl_opt={}</script>"
        self.assertEqual(detect_block(503, html_headers(), body.encode()).kind, "challenge")
        self.assertEqual(detect_block(503, html_headers(), body).kind, "challenge")

    def test_none_body_and_headers(self):
        sig = detect_block(403, None, None)
        self.assertEqual(sig.kind, "waf_block")
        self.assertEqual(sig.provider, "generic")

    def test_string_status(self):
        sig = detect_block("403", {}, b"")
        self.assertEqual(sig.kind, "waf_block")

    def test_to_dict(self):
        sig = detect_block(403, {"cf-mitigated": "challenge"}, b"")
        data = sig.to_dict()
        self.assertEqual(data["kind"], "challenge")
        self.assertEqual(data["provider"], "cloudflare")
        self.assertEqual(data["error_code"], "blocked_challenge")
        self.assertEqual(data["evidence"], ["header:cf-mitigated=challenge"])


class ParseRetryAfterTests(unittest.TestCase):
    def test_seconds(self):
        self.assertEqual(parse_retry_after("120"), 120.0)
        self.assertEqual(parse_retry_after("0"), 0.0)
        self.assertEqual(parse_retry_after("-5"), 0.0)

    def test_http_date(self):
        self.assertEqual(parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT"), 0.0)
        future = formatdate(time.time() + 60, usegmt=True)
        value = parse_retry_after(future)
        self.assertIsNotNone(value)
        self.assertGreater(value, 30.0)

    def test_invalid(self):
        self.assertIsNone(parse_retry_after(None))
        self.assertIsNone(parse_retry_after(""))
        self.assertIsNone(parse_retry_after("soon"))


class PolicyTests(unittest.TestCase):
    def policy(self, **kwargs) -> DetectionPolicy:
        kwargs.setdefault("rng", random.Random(7))
        return DetectionPolicy(**kwargs)

    def test_none_continues(self):
        decision = self.policy().decide(signal("none"))
        self.assertEqual(decision.action, "continue")
        self.assertFalse(decision.retry)
        self.assertIsNone(decision.record_error)

    def test_rate_limit_honours_retry_after(self):
        decision = self.policy().decide(
            signal("rate_limit", 429, retry_after=30.0), attempt=0, has_proxy=True
        )
        self.assertTrue(decision.retry)
        self.assertEqual(decision.action, "retry")
        self.assertGreaterEqual(decision.delay, 30.0)
        self.assertGreaterEqual(decision.host_pause, 30.0)
        self.assertEqual(decision.concurrency_delta, -1)
        self.assertEqual(decision.delay_multiplier, 2.0)
        self.assertFalse(decision.rotate_proxy)
        self.assertEqual(decision.record_error, "rate_limited")

    def test_rate_limit_can_rotate_proxy_when_configured(self):
        decision = self.policy(rotate_proxy_on_rate_limit=True).decide(
            signal("rate_limit", 429, retry_after=30.0), attempt=0, has_proxy=True
        )
        self.assertTrue(decision.rotate_proxy)

    def test_rate_limit_backoff_without_retry_after(self):
        policy = self.policy()
        d0 = policy.decide(signal("rate_limit", 429), attempt=0)
        d1 = policy.decide(signal("rate_limit", 429), attempt=1)
        d2 = policy.decide(signal("rate_limit", 429), attempt=2)
        self.assertTrue(0.5 <= d0.delay <= 1.0)
        self.assertTrue(1.0 <= d1.delay <= 2.0)
        self.assertFalse(d2.retry)
        self.assertEqual(d2.action, "pause_host")
        self.assertEqual(d2.delay, 0.0)
        self.assertTrue(2.0 <= d2.host_pause <= 4.0)

    def test_rate_limit_retry_after_too_long(self):
        decision = self.policy(max_retry_after=300.0, max_host_pause=900.0).decide(
            signal("rate_limit", 429, retry_after=3600.0), attempt=0
        )
        self.assertFalse(decision.retry)
        self.assertEqual(decision.action, "pause_host")
        self.assertLessEqual(decision.host_pause, 900.0)
        self.assertEqual(decision.record_error, "rate_limited")

    def test_rate_limit_circuit_breaker(self):
        decision = self.policy(max_consecutive_blocks=3).decide(
            signal("rate_limit", 429), attempt=0, consecutive=3
        )
        self.assertTrue(decision.stop_host)
        self.assertEqual(decision.action, "stop_host")
        self.assertFalse(decision.retry)
        self.assertEqual(decision.host_pause, 900.0)

    def test_challenge_pauses_and_rotates(self):
        decision = self.policy().decide(signal("challenge", 403), attempt=0, has_proxy=True)
        self.assertFalse(decision.retry)
        self.assertEqual(decision.action, "pause_host")
        self.assertTrue(60.0 * 0.85 <= decision.host_pause <= 60.0 * 1.15)
        self.assertTrue(decision.rotate_proxy)
        self.assertEqual(decision.concurrency_delta, -1)
        self.assertEqual(decision.delay_multiplier, 2.0)
        self.assertEqual(decision.record_error, "blocked_challenge")

    def test_challenge_without_proxy_does_not_rotate(self):
        decision = self.policy().decide(signal("challenge", 403), has_proxy=False)
        self.assertFalse(decision.rotate_proxy)

    def test_challenge_escalates_and_stops(self):
        policy = self.policy(max_consecutive_blocks=3)
        d1 = policy.decide(signal("challenge", 403), consecutive=1)
        d2 = policy.decide(signal("challenge", 403), consecutive=2)
        d3 = policy.decide(signal("challenge", 403), consecutive=3)
        self.assertTrue(60.0 * 0.85 <= d1.host_pause <= 60.0 * 1.15)
        self.assertTrue(120.0 * 0.85 <= d2.host_pause <= 120.0 * 1.15)
        self.assertTrue(d3.stop_host)
        self.assertEqual(d3.action, "stop_host")
        self.assertEqual(d3.host_pause, 900.0)

    def test_waf_block_pauses_and_rotates(self):
        decision = self.policy().decide(signal("waf_block", 403), has_proxy=True)
        self.assertFalse(decision.retry)
        self.assertTrue(120.0 * 0.85 <= decision.host_pause <= 120.0 * 1.15)
        self.assertTrue(decision.rotate_proxy)
        self.assertEqual(decision.record_error, "blocked_waf")

    def test_captcha_never_retries_or_rotates(self):
        decision = self.policy().decide(signal("captcha", 403), has_proxy=True)
        self.assertFalse(decision.retry)
        self.assertFalse(decision.rotate_proxy)
        self.assertEqual(decision.action, "pause_host")
        self.assertGreater(decision.host_pause, 0.0)
        self.assertEqual(decision.record_error, "blocked_captcha")

    def test_captcha_circuit_breaker(self):
        decision = self.policy(max_consecutive_blocks=3).decide(
            signal("captcha", 403), consecutive=3, has_proxy=True
        )
        self.assertTrue(decision.stop_host)
        self.assertFalse(decision.rotate_proxy)

    def test_auth_wall_drops_without_rotation(self):
        decision = self.policy().decide(
            signal("auth_wall", 401), has_proxy=True, consecutive_auth=1
        )
        self.assertEqual(decision.action, "drop")
        self.assertFalse(decision.retry)
        self.assertFalse(decision.rotate_proxy)
        self.assertEqual(decision.host_pause, 0.0)
        self.assertEqual(decision.record_error, "auth_wall")

    def test_auth_wall_stops_host_after_threshold(self):
        decision = self.policy(max_auth_walls=2).decide(
            signal("auth_wall", 401), has_proxy=True, consecutive_auth=2
        )
        self.assertTrue(decision.stop_host)
        self.assertEqual(decision.action, "stop_host")
        self.assertFalse(decision.rotate_proxy)

    def test_soft_404_drops(self):
        decision = self.policy().decide(signal("soft_404", 200), has_proxy=True)
        self.assertEqual(decision.action, "drop")
        self.assertFalse(decision.retry)
        self.assertFalse(decision.rotate_proxy)
        self.assertEqual(decision.host_pause, 0.0)
        self.assertEqual(decision.record_error, "soft_404")

    def test_unavailable_retries_with_backoff(self):
        decision = self.policy().decide(signal("unavailable", 503), attempt=0, has_proxy=True)
        self.assertTrue(decision.retry)
        self.assertEqual(decision.action, "retry")
        self.assertTrue(0.5 <= decision.delay <= 1.0)
        self.assertEqual(decision.host_pause, decision.delay)
        self.assertEqual(decision.concurrency_delta, -1)
        self.assertEqual(decision.delay_multiplier, 1.5)
        self.assertFalse(decision.rotate_proxy)
        self.assertEqual(decision.record_error, "http_503")

    def test_unavailable_exhausted(self):
        decision = self.policy(max_retries=2).decide(signal("unavailable", 503), attempt=2)
        self.assertFalse(decision.retry)
        self.assertEqual(decision.action, "drop")
        self.assertEqual(decision.delay, 0.0)

    def test_500_retries_without_host_pause(self):
        decision = self.policy().decide(signal("unavailable", 500), attempt=0)
        self.assertTrue(decision.retry)
        self.assertEqual(decision.host_pause, 0.0)
        self.assertEqual(decision.concurrency_delta, 0)
        self.assertEqual(decision.delay_multiplier, 1.0)

    def test_policy_never_emits_forbidden_action(self):
        policy = self.policy()
        for kind in ("none", "soft_404", "rate_limit", "unavailable", "challenge", "captcha", "waf_block", "auth_wall"):
            decision = policy.decide(signal(kind, 403), has_proxy=True, consecutive=1, consecutive_auth=1)
            self.assertNotIn(decision.action, FORBIDDEN_ACTIONS)

    def test_policy_rng_is_deterministic(self):
        a = DetectionPolicy(rng=random.Random(123))
        b = DetectionPolicy(rng=random.Random(123))
        for attempt in range(3):
            self.assertEqual(
                a.decide(signal("rate_limit", 429), attempt=attempt).delay,
                b.decide(signal("rate_limit", 429), attempt=attempt).delay,
            )

    def test_max_host_pause_is_clamped_to_guardrail(self):
        policy = DetectionPolicy(max_host_pause=5000.0)
        self.assertEqual(policy.max_host_pause, 900.0)

    def test_guardrail_caps_rate_limit_retries(self):
        policy = DetectionPolicy(
            max_retries=5,
            guardrails=Guardrails(max_retries_on_rate_limit=1),
            rng=random.Random(7),
        )
        self.assertEqual(policy.rate_limit_retries, 1)
        self.assertTrue(policy.decide(signal("rate_limit", 429), attempt=0).retry)
        self.assertFalse(policy.decide(signal("rate_limit", 429), attempt=1).retry)


class GuardrailTests(unittest.TestCase):
    def test_defaults_validate(self):
        Guardrails().validate()

    def test_validate_rejects_disabled_core_guardrails(self):
        for kwargs in (
            {"respect_robots": False},
            {"never_solve_captchas": False},
            {"never_bypass_auth": False},
            {"allow_proxy_rotation_on_captcha": True},
            {"allow_proxy_rotation_on_auth": True},
            {"max_host_pause": 0},
            {"max_retries_on_rate_limit": -1},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(GuardrailViolation):
                    Guardrails(**kwargs).validate()

    def test_policy_rejects_invalid_guardrails(self):
        with self.assertRaises(GuardrailViolation):
            DetectionPolicy(guardrails=Guardrails(never_solve_captchas=False))

    def test_assert_robots_allowed(self):
        Guardrails().assert_robots_allowed(True)
        with self.assertRaises(GuardrailViolation):
            Guardrails().assert_robots_allowed(False)

    def test_check_rejects_forbidden_action(self):
        with self.assertRaises(GuardrailViolation):
            Guardrails().check(BlockSignal(kind="none"), PolicyDecision(action="solve_captcha"))

    def test_check_rejects_captcha_retry_and_rotation(self):
        with self.assertRaises(GuardrailViolation):
            Guardrails().check(BlockSignal(kind="captcha"), PolicyDecision(retry=True))
        with self.assertRaises(GuardrailViolation):
            Guardrails().check(BlockSignal(kind="captcha"), PolicyDecision(rotate_proxy=True))

    def test_check_rejects_auth_retry_and_rotation(self):
        with self.assertRaises(GuardrailViolation):
            Guardrails().check(BlockSignal(kind="auth_wall"), PolicyDecision(retry=True))
        with self.assertRaises(GuardrailViolation):
            Guardrails().check(BlockSignal(kind="auth_wall"), PolicyDecision(rotate_proxy=True))

    def test_check_rejects_soft_404_retry(self):
        with self.assertRaises(GuardrailViolation):
            Guardrails().check(BlockSignal(kind="soft_404"), PolicyDecision(retry=True))


class GuardTests(unittest.TestCase):
    def guard(self, **kwargs) -> DetectionGuard:
        kwargs.setdefault("rng", random.Random(11))
        return DetectionGuard(DetectionPolicy(**kwargs))

    def test_guard_escalates_and_stops_host(self):
        guard = self.guard(max_consecutive_blocks=3)
        d1 = guard.observe("example.com", signal("challenge", 403), has_proxy=True, now=100.0)
        self.assertEqual(d1.action, "pause_host")
        self.assertFalse(guard.is_stopped("example.com"))
        d2 = guard.observe("example.com", signal("challenge", 403), has_proxy=True, now=200.0)
        self.assertEqual(d2.action, "pause_host")
        self.assertGreater(d2.host_pause, d1.host_pause)
        d3 = guard.observe("example.com", signal("challenge", 403), has_proxy=True, now=300.0)
        self.assertEqual(d3.action, "stop_host")
        self.assertTrue(d3.stop_host)
        self.assertTrue(guard.is_stopped("example.com"))
        self.assertEqual(guard.stopped_hosts(), {"example.com"})
        d4 = guard.observe("example.com", signal("challenge", 403), now=400.0)
        self.assertEqual(d4.action, "stop_host")
        self.assertIn("already stopped", d4.reason)

    def test_guard_success_resets_consecutive_blocks(self):
        guard = self.guard()
        guard.observe("example.com", signal("challenge", 403), now=1.0)
        guard.observe("example.com", signal("none", 200), now=2.0)
        decision = guard.observe("example.com", signal("challenge", 403), now=3.0)
        self.assertTrue(60.0 * 0.85 <= decision.host_pause <= 60.0 * 1.15)
        self.assertFalse(guard.is_stopped("example.com"))

    def test_guard_soft_404_does_not_reset_or_increment(self):
        guard = self.guard()
        guard.observe("example.com", signal("challenge", 403), now=1.0)
        guard.observe("example.com", signal("soft_404", 200), now=2.0)
        decision = guard.observe("example.com", signal("challenge", 403), now=3.0)
        self.assertTrue(120.0 * 0.85 <= decision.host_pause <= 120.0 * 1.15)

    def test_guard_unavailable_does_not_increment_blocks(self):
        guard = self.guard(max_consecutive_blocks=2)
        for i in range(4):
            decision = guard.observe("example.com", signal("unavailable", 503), attempt=i, now=float(i))
            self.assertFalse(decision.stop_host)
        self.assertFalse(guard.is_stopped("example.com"))

    def test_guard_auth_wall_stops_after_threshold(self):
        guard = self.guard(max_auth_walls=2)
        d1 = guard.observe("example.com", signal("auth_wall", 401), now=1.0)
        self.assertEqual(d1.action, "drop")
        self.assertFalse(guard.is_stopped("example.com"))
        d2 = guard.observe("example.com", signal("auth_wall", 401), now=2.0)
        self.assertEqual(d2.action, "stop_host")
        self.assertTrue(guard.is_stopped("example.com"))

    def test_guard_auth_wall_reset_by_success(self):
        guard = self.guard(max_auth_walls=2)
        guard.observe("example.com", signal("auth_wall", 401), now=1.0)
        guard.observe("example.com", signal("none", 200), now=2.0)
        decision = guard.observe("example.com", signal("auth_wall", 401), now=3.0)
        self.assertEqual(decision.action, "drop")
        self.assertFalse(guard.is_stopped("example.com"))

    def test_guard_snapshot(self):
        guard = self.guard()
        guard.observe("example.com", signal("challenge", 403), now=10.0)
        guard.observe("example.com", signal("captcha", 403), now=20.0)
        guard.observe("example.com", signal("soft_404", 200), now=30.0)
        snap = guard.snapshot(now=30.0)["example.com"]
        self.assertEqual(snap["challenges"], 1)
        self.assertEqual(snap["captchas"], 1)
        self.assertEqual(snap["soft_404s"], 1)
        self.assertEqual(snap["total_blocks"], 2)
        self.assertEqual(snap["last_kind"], "soft_404")
        self.assertFalse(snap["stopped"])
        self.assertGreater(snap["paused_for"], 0.0)

    def test_evaluate_response(self):
        guard = self.guard()
        sig, decision = evaluate_response(
            403, {"cf-mitigated": "challenge"}, b"", guard, "example.com", has_proxy=True
        )
        self.assertEqual(sig.kind, "challenge")
        self.assertEqual(decision.action, "pause_host")
        self.assertEqual(guard.snapshot()["example.com"]["challenges"], 1)


class IntegrationHelperTests(unittest.TestCase):
    def test_apply_to_limiter(self):
        calls = []

        class FakeLimiter:
            base_delay = 0.5

            def __init__(self):
                self.hosts = {"example.com": SimpleNamespace(delay=1.0, limit=4)}

            def pause(self, host, seconds):
                calls.append((host, seconds))

        limiter = FakeLimiter()
        decision = PolicyDecision(
            host_pause=10.0, delay_multiplier=2.0, concurrency_delta=-1, max_delay=30.0
        )
        apply_to_limiter(limiter, "example.com", decision)
        self.assertEqual(calls, [("example.com", 10.0)])
        self.assertAlmostEqual(limiter.hosts["example.com"].delay, 2.1)
        self.assertEqual(limiter.hosts["example.com"].limit, 3)

    def test_apply_to_limiter_floors_concurrency_and_caps_delay(self):
        class FakeLimiter:
            base_delay = 0.5

            def __init__(self):
                self.hosts = {"example.com": SimpleNamespace(delay=25.0, limit=1)}

            def pause(self, host, seconds):
                pass

        limiter = FakeLimiter()
        decision = PolicyDecision(delay_multiplier=2.0, concurrency_delta=-1, max_delay=30.0)
        apply_to_limiter(limiter, "example.com", decision)
        self.assertEqual(limiter.hosts["example.com"].limit, 1)
        self.assertEqual(limiter.hosts["example.com"].delay, 30.0)

    def test_apply_to_limiter_without_hosts_dict(self):
        calls = []

        class MinimalLimiter:
            def pause(self, host, seconds):
                calls.append((host, seconds))

        apply_to_limiter(MinimalLimiter(), "example.com", PolicyDecision(host_pause=5.0))
        self.assertEqual(calls, [("example.com", 5.0)])

    def test_penalize_proxy_old_pool(self):
        calls = []

        class FakePool:
            def report(self, proxy, ok):
                calls.append((proxy, ok))

        pool = FakePool()
        penalize_proxy(pool, "http://p1", PolicyDecision(rotate_proxy=True))
        self.assertEqual(calls, [("http://p1", False)])
        penalize_proxy(pool, "http://p1", PolicyDecision(rotate_proxy=False))
        penalize_proxy(pool, None, PolicyDecision(rotate_proxy=True))
        self.assertEqual(calls, [("http://p1", False)])

    def test_penalize_proxy_keyword_pool_and_rotate_host(self):
        calls = []
        rotated = []

        class FakePool:
            def report(self, proxy, *, ok=None, host=None, outcome=None):
                calls.append((proxy, ok, host, outcome))

            def rotate_host(self, host):
                rotated.append(host)

        pool = FakePool()
        penalize_proxy(
            pool, "http://p1", PolicyDecision(rotate_proxy=True), host="example.com"
        )
        self.assertEqual(calls, [("http://p1", False, "example.com", "host_block")])
        self.assertEqual(rotated, ["example.com"])
        penalize_proxy(pool, "http://p1", PolicyDecision(rotate_proxy=False), host="example.com")
        self.assertEqual(len(calls), 1)
        self.assertEqual(rotated, ["example.com"])


if __name__ == "__main__":
    unittest.main()
