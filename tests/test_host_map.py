"""Unit tests for the host= Mapping feature.

Covers _host_key, _parse_host_key, host-map construction validation,
and _resolve_hostname routing.  Each test name references the edge-case
number from the design review where relevant.
"""
from __future__ import annotations

import importlib
import unittest
from unittest import mock

import httpx2
import spnego

api = importlib.import_module("httpx2_negotiate_sspi.api")


# ---------------------------------------------------------------------------
# Shared fake infrastructure
# ---------------------------------------------------------------------------


def _make_fake_client(test_case):
    """Patch spnego.client and collect created fake contexts on test_case.contexts."""
    instances: list = []

    def fake_client(**kwargs):
        class FakeCtx:
            complete = False
            context_attr = spnego.ContextReq(0)

            def step(self, in_token=None):
                return b"token-1"

        ctx = FakeCtx()
        ctx.create_kwargs = kwargs
        instances.append(ctx)
        return ctx

    test_case.contexts = instances
    return mock.patch.object(api.spnego, "client", side_effect=fake_client)


# ---------------------------------------------------------------------------
# _host_key
# ---------------------------------------------------------------------------


class HostKeyTests(unittest.TestCase):

    def test_plain_bytes_lowercased(self):
        self.assertEqual(api._host_key(b"App.Corp"), b"app.corp")

    def test_trailing_dot_stripped(self):
        self.assertEqual(api._host_key(b"app.corp."), b"app.corp")

    def test_uppercase_and_trailing_dot(self):
        self.assertEqual(api._host_key(b"App.Corp."), b"app.corp")

    def test_no_trailing_dot_unchanged(self):
        self.assertEqual(api._host_key(b"localhost"), b"localhost")

    def test_ipv6_lowercased(self):
        self.assertEqual(api._host_key(b"::1"), b"::1")


# ---------------------------------------------------------------------------
# _parse_host_key
# ---------------------------------------------------------------------------


class ParseHostKeyTests(unittest.TestCase):

    def test_plain_hostname(self):
        key, port = api._parse_host_key("app.corp")
        self.assertEqual(key, b"app.corp")
        self.assertIsNone(port)

    def test_hostname_with_port(self):
        key, port = api._parse_host_key("app.corp:8080")
        self.assertEqual(key, b"app.corp")
        self.assertEqual(port, 8080)

    def test_https_url_implies_port_443(self):
        key, port = api._parse_host_key("https://app.corp")
        self.assertEqual(key, b"app.corp")
        self.assertEqual(port, 443)

    def test_http_url_implies_port_80(self):
        key, port = api._parse_host_key("http://app.corp")
        self.assertEqual(key, b"app.corp")
        self.assertEqual(port, 80)

    def test_uppercase_key_lowercased(self):
        key, _ = api._parse_host_key("App.Corp")
        self.assertEqual(key, b"app.corp")

    def test_trailing_dot_stripped(self):
        key, _ = api._parse_host_key("app.corp.")
        self.assertEqual(key, b"app.corp")

    def test_uppercase_and_trailing_dot(self):
        key, _ = api._parse_host_key("App.Corp.")
        self.assertEqual(key, b"app.corp")

    def test_ipv6_no_port(self):
        key, port = api._parse_host_key("[::1]")
        self.assertEqual(key, b"::1")
        self.assertIsNone(port)

    def test_ipv6_with_port(self):
        key, port = api._parse_host_key("[::1]:8080")
        self.assertEqual(key, b"::1")
        self.assertEqual(port, 8080)

    def test_httpx_url_accepted(self):
        url = httpx2.URL("https://app.corp/")
        key, port = api._parse_host_key(url)
        self.assertEqual(key, b"app.corp")
        self.assertEqual(port, 443)

    def test_empty_string_raises(self):
        with self.assertRaises(ValueError):
            api._parse_host_key("")

    def test_whitespace_only_raises(self):
        with self.assertRaises(ValueError):
            api._parse_host_key("   ")

    def test_path_in_key_raises(self):
        with self.assertRaises(ValueError):
            api._parse_host_key("app.corp/path")

    def test_query_in_key_raises(self):
        with self.assertRaises(ValueError):
            api._parse_host_key("https://app.corp?q=1")

    def test_invalid_port_raises(self):
        with self.assertRaises(ValueError):
            api._parse_host_key("app.corp:99999")

    def test_port_zero_raises(self):
        with self.assertRaises(ValueError):
            api._parse_host_key("app.corp:0")

    def test_invalid_url_string_raises(self):
        """A string that httpx2.URL cannot parse raises ValueError."""
        with self.assertRaises(ValueError):
            api._parse_host_key("[::1")


# ---------------------------------------------------------------------------
# Host-map construction validation (__init__)
# ---------------------------------------------------------------------------


class HostMapInitTests(unittest.TestCase):

    def test_non_str_value_raises(self):
        with self.assertRaises(ValueError):
            api.HttpNegotiateAuth(host={"app.corp": None})

    def test_integer_value_raises(self):
        with self.assertRaises(ValueError):
            api.HttpNegotiateAuth(host={"app.corp": 42})

    def test_empty_str_value_raises(self):
        with self.assertRaises(ValueError):
            api.HttpNegotiateAuth(host={"app.corp": ""})

    def test_whitespace_only_value_raises(self):
        with self.assertRaises(ValueError):
            api.HttpNegotiateAuth(host={"app.corp": "   "})

    def test_whitespace_stripped_from_value(self):
        auth = api.HttpNegotiateAuth(
            host={"app.corp": "  spn.corp  "}, mutual_authentication=False
        )
        parsed = api._parse_host_key("app.corp")
        self.assertEqual(auth._host_map[parsed], "spn.corp")

    def test_duplicate_normalized_key_raises(self):
        # "App.Corp" and "app.corp." both normalize to (b"app.corp", None)
        with self.assertRaises(ValueError):
            api.HttpNegotiateAuth(
                host={"App.Corp": "spn1.corp", "app.corp.": "spn2.corp"}
            )

    def test_valid_map_stored(self):
        auth = api.HttpNegotiateAuth(
            host={"app.corp": "spn.corp", "app.corp:8443": "spn8443.corp"},
            mutual_authentication=False,
        )
        self.assertIsNone(auth._host)
        self.assertIsNotNone(auth._host_map)
        self.assertEqual(len(auth._host_map), 2)

    def test_empty_map_stored(self):
        auth = api.HttpNegotiateAuth(host={}, mutual_authentication=False)
        self.assertIsNotNone(auth._host_map)
        self.assertEqual(len(auth._host_map), 0)

    def test_bad_key_raises_on_construction(self):
        with self.assertRaises(ValueError):
            api.HttpNegotiateAuth(host={"app.corp/bad": "spn.corp"})

    def test_httpx2_url_key_accepted(self):
        """Mapping[httpx2.URL, str] keys are parsed correctly."""
        key = httpx2.URL("https://app.corp/")
        auth = api.HttpNegotiateAuth(
            host={key: "spn.corp"},
            mutual_authentication=False,
        )
        parsed = api._parse_host_key(key)
        self.assertEqual(auth._host_map[parsed], "spn.corp")

    def test_mixed_str_and_url_keys_accepted(self):
        """Mapping with both str and httpx2.URL keys works."""
        url_key = httpx2.URL("https://app.corp/")
        auth = api.HttpNegotiateAuth(
            host={"other.corp": "spn-other.corp", url_key: "spn-app.corp"},
            mutual_authentication=False,
        )
        self.assertEqual(len(auth._host_map), 2)


# ---------------------------------------------------------------------------
# _resolve_hostname with a host map
# ---------------------------------------------------------------------------


class HostMapRoutingTests(unittest.TestCase):

    def setUp(self):
        self.client_patch = _make_fake_client(self)
        self.getaddrinfo_patch = mock.patch.object(
            api.socket,
            "getaddrinfo",
            return_value=[(None, None, None, "canonical.example.com")],
        )
        self.client_patch.start()
        self.getaddrinfo_patch.start()

    def tearDown(self):
        self.getaddrinfo_patch.stop()
        self.client_patch.stop()

    def _hostname(self, auth, url: str) -> str:
        """Drive auth_flow to the first retry and return the hostname passed to spnego.client."""
        request = httpx2.Request("GET", url)
        flow = auth.auth_flow(request)
        first = next(flow)
        flow.send(
            httpx2.Response(
                401, headers={"WWW-Authenticate": "Negotiate"}, request=first
            )
        )
        return self.contexts[-1].create_kwargs["hostname"]

    # --- Case 1: map set, no match, canonicalize_hostname=True → DNS still runs ---

    def test_no_match_with_canonicalize_runs_dns(self):
        auth = api.HttpNegotiateAuth(
            host={"other.corp": "spn.corp"},
            canonicalize_hostname=True,
            mutual_authentication=False,
        )
        hostname = self._hostname(auth, "https://app.corp/")
        api.socket.getaddrinfo.assert_called_once()
        self.assertEqual(hostname, "canonical.example.com")

    def test_no_match_no_canonicalize_uses_request_host(self):
        auth = api.HttpNegotiateAuth(
            host={"other.corp": "spn.corp"}, mutual_authentication=False
        )
        hostname = self._hostname(auth, "https://app.corp/")
        api.socket.getaddrinfo.assert_not_called()
        self.assertEqual(hostname, "app.corp")

    def test_map_hit_suppresses_dns(self):
        auth = api.HttpNegotiateAuth(
            host={"app.corp": "spn.corp"},
            canonicalize_hostname=True,
            mutual_authentication=False,
        )
        hostname = self._hostname(auth, "https://app.corp/")
        api.socket.getaddrinfo.assert_not_called()
        self.assertEqual(hostname, "spn.corp")

    # --- Case 2: same host, two ports → different SPNs ---

    def test_port_specific_key_wins_over_host_only(self):
        auth = api.HttpNegotiateAuth(
            host={"app.corp": "default.corp", "app.corp:8443": "port8443.corp"},
            mutual_authentication=False,
        )
        self.assertEqual(self._hostname(auth, "https://app.corp:8443/"), "port8443.corp")
        self.assertEqual(self._hostname(auth, "https://app.corp/"), "default.corp")

    def test_host_only_key_matches_nonstandard_port(self):
        auth = api.HttpNegotiateAuth(
            host={"app.corp": "spn.corp"}, mutual_authentication=False
        )
        self.assertEqual(self._hostname(auth, "https://app.corp:9999/"), "spn.corp")

    # --- Case 3: uppercase key normalized ---

    def test_uppercase_key_matches_lowercase_request_host(self):
        auth = api.HttpNegotiateAuth(
            host={"App.Corp": "spn.corp"}, mutual_authentication=False
        )
        self.assertEqual(self._hostname(auth, "https://app.corp/"), "spn.corp")

    # --- Case 4: trailing dot in key ---

    def test_trailing_dot_key_matches(self):
        auth = api.HttpNegotiateAuth(
            host={"app.corp.": "spn.corp"}, mutual_authentication=False
        )
        self.assertEqual(self._hostname(auth, "https://app.corp/"), "spn.corp")

    # --- Case 6: IPv6 ---

    def test_ipv6_key_matches(self):
        auth = api.HttpNegotiateAuth(
            host={"[::1]": "spn.corp"}, mutual_authentication=False
        )
        self.assertEqual(self._hostname(auth, "http://[::1]/"), "spn.corp")

    # --- Port inference from scheme ---

    def test_https_url_key_implies_port_443(self):
        auth = api.HttpNegotiateAuth(
            host={"https://app.corp": "spn443.corp"}, mutual_authentication=False
        )
        self.assertEqual(self._hostname(auth, "https://app.corp/"), "spn443.corp")

    def test_explicit_port_443_key_matches_https_default(self):
        auth = api.HttpNegotiateAuth(
            host={"app.corp:443": "spn443.corp"}, mutual_authentication=False
        )
        self.assertEqual(self._hostname(auth, "https://app.corp/"), "spn443.corp")

    def test_explicit_port_80_key_matches_http_default(self):
        auth = api.HttpNegotiateAuth(
            host={"app.corp:80": "spn80.corp"}, mutual_authentication=False
        )
        self.assertEqual(self._hostname(auth, "http://app.corp/"), "spn80.corp")

    # --- Empty map falls through ---

    def test_empty_map_uses_request_host(self):
        auth = api.HttpNegotiateAuth(host={}, mutual_authentication=False)
        self.assertEqual(self._hostname(auth, "https://app.corp/"), "app.corp")
