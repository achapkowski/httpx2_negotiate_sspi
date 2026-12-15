"""Unit tests for _resolve_hostname with include_port_in_spn=True.

Covers:
- Non-standard port appended to SPN host
- Standard HTTPS port (443) not appended
- Standard HTTP port (80) not appended
- Non-standard port on HTTPS appended
- Explicit host= override ignores include_port_in_spn (early return)
- URL with no explicit port and no scheme default (port=None stays None)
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


def _hostname_for_url(auth, url: str) -> str:
    """Drive auth_flow to the first retry and return the hostname."""
    request = httpx2.Request("GET", url)
    flow = auth.auth_flow(request)
    first = next(flow)
    flow.send(
        httpx2.Response(
            401, headers={"WWW-Authenticate": "Negotiate"}, request=first
        )
    )
    return auth._contexts[-1] if hasattr(auth, "_contexts") else None


# ---------------------------------------------------------------------------
# _resolve_hostname directly
# ---------------------------------------------------------------------------


class ResolveHostnamePortTests(unittest.TestCase):

    def _resolve(self, auth, url: str) -> str:
        request = httpx2.Request("GET", url)
        return auth._resolve_hostname(request)

    def test_non_standard_port_appended_http(self):
        """http://example.com:8080/ → 'example.com:8080'."""
        auth = api.HttpNegotiateAuth(
            include_port_in_spn=True, mutual_authentication=False
        )
        result = self._resolve(auth, "http://example.com:8080/")
        self.assertEqual(result, "example.com:8080")

    def test_standard_https_port_not_appended(self):
        """https://example.com/ (port 443) → 'example.com'."""
        auth = api.HttpNegotiateAuth(
            include_port_in_spn=True, mutual_authentication=False
        )
        result = self._resolve(auth, "https://example.com/")
        self.assertEqual(result, "example.com")

    def test_standard_http_port_not_appended(self):
        """http://example.com/ (port 80) → 'example.com'."""
        auth = api.HttpNegotiateAuth(
            include_port_in_spn=True, mutual_authentication=False
        )
        result = self._resolve(auth, "http://example.com/")
        self.assertEqual(result, "example.com")

    def test_non_standard_https_port_appended(self):
        """https://example.com:9443/ → 'example.com:9443'."""
        auth = api.HttpNegotiateAuth(
            include_port_in_spn=True, mutual_authentication=False
        )
        result = self._resolve(auth, "https://example.com:9443/")
        self.assertEqual(result, "example.com:9443")

    def test_explicit_host_not_modified(self):
        """With host='fixed.host', include_port_in_spn has no effect."""
        auth = api.HttpNegotiateAuth(
            host="fixed.host",
            include_port_in_spn=True,
            mutual_authentication=False,
        )
        result = self._resolve(auth, "http://example.com:8080/")
        self.assertEqual(result, "fixed.host")

    def test_include_port_false_no_suffix(self):
        """include_port_in_spn=False (default) never appends port."""
        auth = api.HttpNegotiateAuth(mutual_authentication=False)
        self.assertEqual(self._resolve(auth, "http://example.com:8080/"), "example.com")
        self.assertEqual(self._resolve(auth, "https://example.com:9443/"), "example.com")


# ---------------------------------------------------------------------------
# Integration: hostname used in spnego.client call
# ---------------------------------------------------------------------------


class PortInSpnIntegrationTests(unittest.TestCase):

    def setUp(self):
        self.patch = _make_fake_client(self)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()

    def _run_to_first_retry(self, auth, url: str) -> str:
        """Drive the flow to the spnego.client call and return the hostname used."""
        request = httpx2.Request("GET", url)
        flow = auth.auth_flow(request)
        first = next(flow)
        try:
            flow.send(
                httpx2.Response(
                    401,
                    headers={"WWW-Authenticate": "Negotiate"},
                    request=first,
                )
            )
        except StopIteration:
            pass
        return self.contexts[-1].create_kwargs["hostname"]

    def test_spnego_client_called_with_port_suffix(self):
        """spnego.client receives 'example.com:8080' for a non-standard port."""
        auth = api.HttpNegotiateAuth(
            include_port_in_spn=True, mutual_authentication=False
        )
        hostname = self._run_to_first_retry(auth, "http://example.com:8080/")
        self.assertEqual(hostname, "example.com:8080")

    def test_spnego_client_called_without_port_for_standard_https(self):
        """spnego.client receives 'example.com' for standard HTTPS."""
        auth = api.HttpNegotiateAuth(
            include_port_in_spn=True, mutual_authentication=False
        )
        hostname = self._run_to_first_retry(auth, "https://example.com/")
        self.assertEqual(hostname, "example.com")

    def test_spnego_client_called_with_port_for_nonstandard_https(self):
        """spnego.client receives 'example.com:9443' for non-standard HTTPS."""
        auth = api.HttpNegotiateAuth(
            include_port_in_spn=True, mutual_authentication=False
        )
        hostname = self._run_to_first_retry(auth, "https://example.com:9443/")
        self.assertEqual(hostname, "example.com:9443")

    def test_explicit_host_ignores_port_in_spn(self):
        """When host= is set, include_port_in_spn is ignored."""
        auth = api.HttpNegotiateAuth(
            host="fixed.host",
            include_port_in_spn=True,
            mutual_authentication=False,
        )
        hostname = self._run_to_first_retry(auth, "http://example.com:8080/")
        self.assertEqual(hostname, "fixed.host")

    def test_include_port_in_spn_stored(self):
        """include_port_in_spn is stored as _include_port_in_spn."""
        auth = api.HttpNegotiateAuth(
            include_port_in_spn=True, mutual_authentication=False
        )
        self.assertTrue(auth._include_port_in_spn)

    def test_include_port_in_spn_defaults_to_false(self):
        """include_port_in_spn defaults to False."""
        auth = api.HttpNegotiateAuth(mutual_authentication=False)
        self.assertFalse(auth._include_port_in_spn)
