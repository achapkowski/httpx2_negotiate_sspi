"""Unit tests for _parse_allowed_pattern, _host_allowed, and the
allowed_hosts parameter of HttpNegotiateAuth.

Covers:
- _parse_allowed_pattern: all patterns (*, wildcard, exact host, host:port,
  URL with scheme, httpx2.URL input, error cases)
- _host_allowed: * pattern, wildcard matches and non-matches, exact host with
  and without port, empty list
- HttpNegotiateAuth.__init__: allowed_hosts=[] raises, allowed_hosts=None,
  allowed_hosts=["*"], allowed_hosts=["example.com", "*.corp"]
- auth_flow: request blocked when host not allowed, request passes when allowed
"""
from __future__ import annotations

import base64
import importlib
import unittest
from unittest import mock

import httpx2
import spnego

api = importlib.import_module("httpx2_negotiate_sspi.api")


# ---------------------------------------------------------------------------
# Shared fake infrastructure (mirrors test_mutual_auth.py)
# ---------------------------------------------------------------------------


def _make_fake_client(test_case):
    """Patch spnego.client and collect fake contexts on test_case.contexts."""
    instances: list = []

    def fake_client(**kwargs):
        class FakeCtx:
            complete = False
            context_attr = spnego.ContextReq(0)

            def step(self, in_token=None):
                return b"token"

        ctx = FakeCtx()
        ctx.create_kwargs = kwargs
        instances.append(ctx)
        return ctx

    test_case.contexts = instances
    return mock.patch.object(api.spnego, "client", side_effect=fake_client)


def _make_401(request, scheme="Negotiate"):
    return httpx2.Response(
        401, headers={"WWW-Authenticate": scheme}, request=request
    )


def _make_200(request):
    return httpx2.Response(200, request=request)


# ---------------------------------------------------------------------------
# _parse_allowed_pattern
# ---------------------------------------------------------------------------


class ParseAllowedPatternTests(unittest.TestCase):

    def test_star_returns_match_everything(self):
        host_key, port, is_wildcard = api._parse_allowed_pattern("*")
        self.assertIsNone(host_key)
        self.assertIsNone(port)
        self.assertFalse(is_wildcard)

    def test_wildcard_subdomain(self):
        host_key, port, is_wildcard = api._parse_allowed_pattern("*.example.com")
        self.assertEqual(host_key, b"example.com")
        self.assertIsNone(port)
        self.assertTrue(is_wildcard)

    def test_exact_host(self):
        host_key, port, is_wildcard = api._parse_allowed_pattern("example.com")
        self.assertEqual(host_key, b"example.com")
        self.assertIsNone(port)
        self.assertFalse(is_wildcard)

    def test_host_with_port(self):
        host_key, port, is_wildcard = api._parse_allowed_pattern("example.com:8080")
        self.assertEqual(host_key, b"example.com")
        self.assertEqual(port, 8080)
        self.assertFalse(is_wildcard)

    def test_https_url_implies_port_443(self):
        host_key, port, is_wildcard = api._parse_allowed_pattern("https://example.com")
        self.assertEqual(host_key, b"example.com")
        self.assertEqual(port, 443)
        self.assertFalse(is_wildcard)

    def test_http_url_implies_port_80(self):
        host_key, port, is_wildcard = api._parse_allowed_pattern("http://example.com")
        self.assertEqual(host_key, b"example.com")
        self.assertEqual(port, 80)
        self.assertFalse(is_wildcard)

    def test_httpx2_url_input(self):
        url = httpx2.URL("//example.com")
        host_key, port, is_wildcard = api._parse_allowed_pattern(url)
        self.assertEqual(host_key, b"example.com")
        self.assertIsNone(port)
        self.assertFalse(is_wildcard)

    def test_empty_domain_after_wildcard_prefix_raises(self):
        with self.assertRaises(ValueError):
            api._parse_allowed_pattern("*.")

    def test_empty_string_raises(self):
        with self.assertRaises(ValueError):
            api._parse_allowed_pattern("")

    def test_whitespace_only_raises(self):
        with self.assertRaises(ValueError):
            api._parse_allowed_pattern("   ")

    def test_wildcard_domain_lowercased(self):
        host_key, _, _ = api._parse_allowed_pattern("*.Example.COM")
        self.assertEqual(host_key, b"example.com")

    def test_exact_host_lowercased(self):
        host_key, _, _ = api._parse_allowed_pattern("Example.COM")
        self.assertEqual(host_key, b"example.com")

    def test_httpx2_url_with_explicit_port(self):
        url = httpx2.URL("https://example.com:9443/")
        host_key, port, _ = api._parse_allowed_pattern(url)
        self.assertEqual(host_key, b"example.com")
        self.assertEqual(port, 9443)

    def test_trailing_dot_in_string_pattern_stripped(self):
        """'example.com.' (trailing dot) is normalized to 'example.com'."""
        host_key, port, _ = api._parse_allowed_pattern("example.com.")
        self.assertEqual(host_key, b"example.com")
        self.assertIsNone(port)

    def test_httpx2_url_with_no_host_raises(self):
        """httpx2.URL with an empty raw_host raises ValueError."""
        # Build a URL that has no host component
        url = httpx2.URL("//")
        with self.assertRaises(ValueError):
            api._parse_allowed_pattern(url)

    def test_wildcard_invalid_url_raises(self):
        """A wildcard pattern whose domain part is an invalid URL raises ValueError."""
        with self.assertRaises(ValueError):
            api._parse_allowed_pattern("*.[::1")

    def test_wildcard_with_port_raises(self):
        """'*.example.com:8443' must raise — port would be silently dropped."""
        with self.assertRaises(ValueError):
            api._parse_allowed_pattern("*.example.com:8443")

    def test_wildcard_with_path_raises(self):
        """'*.example.com/path' must raise — path would be silently dropped."""
        with self.assertRaises(ValueError):
            api._parse_allowed_pattern("*.example.com/path")

    def test_wildcard_with_query_raises(self):
        """'*.example.com?q=1' must raise — query would be silently dropped."""
        with self.assertRaises(ValueError):
            api._parse_allowed_pattern("*.example.com?q=1")


# ---------------------------------------------------------------------------
# _host_allowed
# ---------------------------------------------------------------------------


class HostAllowedTests(unittest.TestCase):

    def _req(self, url: str) -> httpx2.Request:
        return httpx2.Request("GET", url)

    def test_star_pattern_always_matches(self):
        patterns = [api._parse_allowed_pattern("*")]
        self.assertTrue(api._host_allowed(self._req("https://anything.example.com/"), patterns))
        self.assertTrue(api._host_allowed(self._req("http://other.com/"), patterns))

    def test_wildcard_matches_subdomain(self):
        patterns = [api._parse_allowed_pattern("*.example.com")]
        self.assertTrue(api._host_allowed(self._req("https://sub.example.com/"), patterns))

    def test_wildcard_matches_base_domain(self):
        # "*.example.com" should also match "example.com" itself
        patterns = [api._parse_allowed_pattern("*.example.com")]
        self.assertTrue(api._host_allowed(self._req("https://example.com/"), patterns))

    def test_wildcard_does_not_match_other_domain(self):
        patterns = [api._parse_allowed_pattern("*.example.com")]
        self.assertFalse(api._host_allowed(self._req("https://other.com/"), patterns))

    def test_exact_host_no_port_matches_any_port(self):
        patterns = [api._parse_allowed_pattern("example.com")]
        self.assertTrue(api._host_allowed(self._req("https://example.com/"), patterns))
        self.assertTrue(api._host_allowed(self._req("https://example.com:9443/"), patterns))
        self.assertTrue(api._host_allowed(self._req("http://example.com/"), patterns))

    def test_exact_host_with_port_matches_only_that_port(self):
        patterns = [api._parse_allowed_pattern("example.com:8080")]
        self.assertTrue(api._host_allowed(self._req("http://example.com:8080/"), patterns))
        self.assertFalse(api._host_allowed(self._req("http://example.com/"), patterns))
        self.assertFalse(api._host_allowed(self._req("https://example.com/"), patterns))

    def test_empty_patterns_returns_false(self):
        self.assertFalse(api._host_allowed(self._req("https://example.com/"), []))

    def test_scheme_default_port_used_when_no_explicit_port(self):
        # Pattern "example.com:80" should match "http://example.com/"
        patterns = [api._parse_allowed_pattern("example.com:80")]
        self.assertTrue(api._host_allowed(self._req("http://example.com/"), patterns))

    def test_multiple_patterns_first_match_wins(self):
        patterns = [
            api._parse_allowed_pattern("other.com"),
            api._parse_allowed_pattern("example.com"),
        ]
        self.assertTrue(api._host_allowed(self._req("https://example.com/"), patterns))

    def test_host_does_not_match_different_host(self):
        patterns = [api._parse_allowed_pattern("example.com")]
        self.assertFalse(api._host_allowed(self._req("https://other.com/"), patterns))

    def test_request_host_trailing_dot_normalized(self):
        """A request URL whose raw_host has a trailing dot is normalized before
        matching, so it still matches the pattern 'example.com'."""
        patterns = [api._parse_allowed_pattern("example.com")]
        # Construct a request with a trailing dot in the URL
        req = httpx2.Request("GET", "https://example.com./")
        self.assertTrue(api._host_allowed(req, patterns))


# ---------------------------------------------------------------------------
# HttpNegotiateAuth.__init__ - allowed_hosts validation
# ---------------------------------------------------------------------------


class AllowedHostsInitTests(unittest.TestCase):

    def test_allowed_hosts_none_stores_none(self):
        auth = api.HttpNegotiateAuth(
            allowed_hosts=None, mutual_authentication=False
        )
        self.assertIsNone(auth._allowed_hosts)

    def test_allowed_hosts_empty_raises(self):
        with self.assertRaises(ValueError) as ctx:
            api.HttpNegotiateAuth(allowed_hosts=[], mutual_authentication=False)
        self.assertIn("empty", str(ctx.exception).lower())

    def test_allowed_hosts_star_stored_as_match_all_pattern(self):
        auth = api.HttpNegotiateAuth(
            allowed_hosts=["*"], mutual_authentication=False
        )
        self.assertIsNotNone(auth._allowed_hosts)
        self.assertEqual(len(auth._allowed_hosts), 1)
        host_key, port, is_wildcard = auth._allowed_hosts[0]
        self.assertIsNone(host_key)
        self.assertIsNone(port)
        self.assertFalse(is_wildcard)

    def test_allowed_hosts_multiple_patterns_stored(self):
        auth = api.HttpNegotiateAuth(
            allowed_hosts=["example.com", "*.corp"],
            mutual_authentication=False,
        )
        self.assertIsNotNone(auth._allowed_hosts)
        self.assertEqual(len(auth._allowed_hosts), 2)
        # First: exact host
        self.assertEqual(auth._allowed_hosts[0], (b"example.com", None, False))
        # Second: wildcard
        self.assertEqual(auth._allowed_hosts[1], (b"corp", None, True))

    def test_allowed_hosts_accepts_httpx2_url(self):
        auth = api.HttpNegotiateAuth(
            allowed_hosts=[httpx2.URL("//example.com")],
            mutual_authentication=False,
        )
        self.assertEqual(len(auth._allowed_hosts), 1)
        self.assertEqual(auth._allowed_hosts[0][0], b"example.com")


# ---------------------------------------------------------------------------
# auth_flow - allowed_hosts gating
# ---------------------------------------------------------------------------


class AllowedHostsAuthFlowTests(unittest.TestCase):

    def setUp(self):
        self.patch = _make_fake_client(self)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()

    def test_blocked_host_yields_request_without_auth(self):
        """When the request host does not match allowed_hosts, the flow yields
        the request unchanged (no auth attempted) and then returns."""
        auth = api.HttpNegotiateAuth(
            allowed_hosts=["allowed.example.com"],
            mutual_authentication=False,
        )
        request = httpx2.Request("GET", "https://blocked.example.com/")
        flow = auth.auth_flow(request)
        sent_request = next(flow)
        # The flow yields the request (passes it through)
        self.assertIs(sent_request, request)
        # No Authorization header should be added
        self.assertNotIn("Authorization", sent_request.headers)
        # Flow should end with StopIteration when we send ANY response
        with self.assertRaises(StopIteration):
            flow.send(_make_200(sent_request))
        # spnego.client must NOT have been called
        self.assertEqual(self.contexts, [])

    def test_allowed_host_proceeds_with_auth(self):
        """When the request host matches allowed_hosts, normal auth flow runs."""
        auth = api.HttpNegotiateAuth(
            allowed_hosts=["example.com"],
            mutual_authentication=False,
        )
        request = httpx2.Request("GET", "https://example.com/")
        flow = auth.auth_flow(request)
        first_request = next(flow)
        # Send a 401 to trigger auth
        retry_request = flow.send(_make_401(first_request))
        self.assertIn("Authorization", retry_request.headers)
        # Complete the flow
        with self.assertRaises(StopIteration):
            flow.send(_make_200(retry_request))
        # spnego.client was called
        self.assertEqual(len(self.contexts), 1)

    def test_allowed_hosts_none_does_not_gate(self):
        """allowed_hosts=None means no gating — all hosts proceed normally."""
        auth = api.HttpNegotiateAuth(
            allowed_hosts=None,
            mutual_authentication=False,
        )
        request = httpx2.Request("GET", "https://any.host.com/")
        flow = auth.auth_flow(request)
        first_request = next(flow)
        retry_request = flow.send(_make_401(first_request))
        self.assertIn("Authorization", retry_request.headers)
        with self.assertRaises(StopIteration):
            flow.send(_make_200(retry_request))

    def test_star_pattern_allows_any_host(self):
        """allowed_hosts=["*"] allows every host."""
        auth = api.HttpNegotiateAuth(
            allowed_hosts=["*"],
            mutual_authentication=False,
        )
        request = httpx2.Request("GET", "https://totally.different.host.example/")
        flow = auth.auth_flow(request)
        first_request = next(flow)
        retry_request = flow.send(_make_401(first_request))
        self.assertIn("Authorization", retry_request.headers)
        with self.assertRaises(StopIteration):
            flow.send(_make_200(retry_request))

    def test_wildcard_pattern_allows_subdomain(self):
        """allowed_hosts=["*.example.com"] allows sub.example.com."""
        auth = api.HttpNegotiateAuth(
            allowed_hosts=["*.example.com"],
            mutual_authentication=False,
        )
        request = httpx2.Request("GET", "https://sub.example.com/")
        flow = auth.auth_flow(request)
        first_request = next(flow)
        retry_request = flow.send(_make_401(first_request))
        self.assertIn("Authorization", retry_request.headers)
        with self.assertRaises(StopIteration):
            flow.send(_make_200(retry_request))

    def test_wildcard_pattern_blocks_non_matching_host(self):
        """allowed_hosts=["*.example.com"] blocks other.com."""
        auth = api.HttpNegotiateAuth(
            allowed_hosts=["*.example.com"],
            mutual_authentication=False,
        )
        request = httpx2.Request("GET", "https://other.com/")
        flow = auth.auth_flow(request)
        sent = next(flow)
        self.assertNotIn("Authorization", sent.headers)
        with self.assertRaises(StopIteration):
            flow.send(_make_200(sent))
        self.assertEqual(self.contexts, [])

    # --- Redirect bypass prevention ---

    def test_redirect_before_auth_to_non_allowed_host_blocked(self):
        """When httpx2 follows a redirect during the initial unauthenticated
        request and the redirect target is not in allowed_hosts, the auth flow
        returns without issuing any credentials."""
        auth = api.HttpNegotiateAuth(
            allowed_hosts=["allowed.example.com"],
            mutual_authentication=False,
        )
        request = httpx2.Request("GET", "https://allowed.example.com/")
        flow = auth.auth_flow(request)
        next(flow)
        # Simulate httpx2 following a redirect to evil.com before returning
        # the 401 to our auth flow.
        evil_req = httpx2.Request("GET", "https://evil.com/")
        redirected_401 = httpx2.Response(
            401, headers={"WWW-Authenticate": "Negotiate"}, request=evil_req
        )
        with self.assertRaises(StopIteration):
            flow.send(redirected_401)
        self.assertEqual(self.contexts, [])

    def test_redirect_during_first_auth_leg_raises(self):
        """When the first auth leg (Authorization header sent) is redirected to
        a non-allowed host, HTTPError is raised to prevent credential exposure."""
        auth = api.HttpNegotiateAuth(
            allowed_hosts=["allowed.example.com"],
            mutual_authentication=False,
        )
        request = httpx2.Request("GET", "https://allowed.example.com/")
        flow = auth.auth_flow(request)
        first_request = next(flow)
        # Initial 401 from allowed host passes the redirect check.
        flow.send(_make_401(first_request))  # yields auth'd request
        # Response to auth'd request comes from evil.com (simulates redirect).
        evil_req = httpx2.Request("GET", "https://evil.com/")
        evil_401 = httpx2.Response(
            401, headers={"WWW-Authenticate": "Negotiate"}, request=evil_req
        )
        with self.assertRaises(httpx2.HTTPError) as exc_ctx:
            flow.send(evil_401)
        self.assertIn("allowed_hosts", str(exc_ctx.exception))

    def test_redirect_during_multi_leg_handshake_raises(self):
        """When a later leg of a multi-round handshake is redirected to a
        non-allowed host, HTTPError is raised."""
        auth = api.HttpNegotiateAuth(
            allowed_hosts=["allowed.example.com"],
            mutual_authentication=False,
        )
        request = httpx2.Request("GET", "https://allowed.example.com/")
        flow = auth.auth_flow(request)
        first_request = next(flow)
        # Initial 401 and first auth leg from allowed host.
        flow.send(_make_401(first_request))  # yields auth'd request
        # Challenge response from allowed host — enters the multi-leg loop.
        challenge_b64 = base64.b64encode(b"challenge").decode()
        challenge_401 = httpx2.Response(
            401,
            headers={"WWW-Authenticate": "Negotiate " + challenge_b64},
            request=first_request,
        )
        flow.send(challenge_401)  # yields auth'd request with response token
        # Second auth leg redirected to evil.com.
        evil_req = httpx2.Request("GET", "https://evil.com/")
        evil_401 = httpx2.Response(
            401, headers={"WWW-Authenticate": "Negotiate"}, request=evil_req
        )
        with self.assertRaises(httpx2.HTTPError) as exc_ctx:
            flow.send(evil_401)
        self.assertIn("allowed_hosts", str(exc_ctx.exception))
