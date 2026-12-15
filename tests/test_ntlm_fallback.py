"""Unit tests for the ntlm_fallback parameter of HttpNegotiateAuth.

Covers:
1. Init validation: ntlm_fallback=True + mutual_authentication=True raises ValueError
2. ntlm_fallback=True + mutual_authentication=False is accepted
3. _make_context on non-Windows with ntlm_fallback=True, scheme=Negotiate,
   no credentials → options=use_negotiate, protocol="negotiate"
4. _make_context on non-Windows with scheme=NTLM (force_ntlm=True),
   no credentials → options=use_ntlm, protocol="ntlm"
5. Server-side NTLM fallback: Negotiate initial exchange, server returns 401
   with only NTLM (no Negotiate token) → recursive NTLM flow completes
6. Server-side NTLM fallback not triggered when ntlm_fallback=False
7. ntlm_fallback stored as _ntlm_fallback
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
# Shared fake infrastructure
# ---------------------------------------------------------------------------


class FakeContext:
    """Fake pyspnego context. step(None) → b"initial-token", then returns None
    to simulate a completed single-leg exchange."""

    def __init__(self, **kwargs):
        self.complete = False
        self.context_attr = spnego.ContextReq(0)
        self.calls: list = []
        self.create_kwargs = kwargs

    def step(self, in_token=None):
        self.calls.append(in_token)
        if in_token is None:
            return b"initial-token"
        # For NTLM multi-leg: return a response token for challenge bytes
        return b"response-token"


def _make_fake_client(test_case):
    """Patch spnego.client and collect fake contexts on test_case.contexts."""
    instances: list[FakeContext] = []

    def fake_client(**kwargs):
        ctx = FakeContext(**kwargs)
        instances.append(ctx)
        return ctx

    test_case.contexts = instances
    return mock.patch.object(api.spnego, "client", side_effect=fake_client)


def _make_401(request, scheme="Negotiate", token=None):
    if token is not None:
        b64 = base64.b64encode(token).decode("ascii")
        header_val = "{} {}".format(scheme, b64)
    else:
        header_val = scheme
    return httpx2.Response(
        401, headers={"WWW-Authenticate": header_val}, request=request
    )


def _make_401_multi(request, schemes):
    """Create a 401 response advertising multiple schemes (no token)."""
    headers = [("WWW-Authenticate", scheme) for scheme in schemes]
    return httpx2.Response(401, headers=headers, request=request)


def _make_200(request):
    return httpx2.Response(200, request=request)


# ---------------------------------------------------------------------------
# Init validation
# ---------------------------------------------------------------------------


class NtlmFallbackInitTests(unittest.TestCase):

    def test_ntlm_fallback_true_with_mutual_auth_true_raises(self):
        """ntlm_fallback=True, mutual_authentication=True must raise ValueError."""
        with self.assertRaises(ValueError) as ctx:
            api.HttpNegotiateAuth(ntlm_fallback=True, mutual_authentication=True)
        msg = str(ctx.exception).lower()
        self.assertIn("ntlm_fallback", msg)

    def test_ntlm_fallback_true_with_mutual_auth_false_accepted(self):
        """ntlm_fallback=True, mutual_authentication=False is valid."""
        auth = api.HttpNegotiateAuth(ntlm_fallback=True, mutual_authentication=False)
        self.assertTrue(auth._ntlm_fallback)
        self.assertFalse(auth._mutual_authentication)

    def test_ntlm_fallback_stored(self):
        auth = api.HttpNegotiateAuth(ntlm_fallback=False, mutual_authentication=False)
        self.assertFalse(auth._ntlm_fallback)

    def test_ntlm_fallback_defaults_to_false(self):
        auth = api.HttpNegotiateAuth(mutual_authentication=False)
        self.assertFalse(auth._ntlm_fallback)


# ---------------------------------------------------------------------------
# _make_context: ntlm_fallback path and force_ntlm path
# ---------------------------------------------------------------------------


class MakeContextNtlmFallbackTests(unittest.TestCase):

    def setUp(self):
        self.patch = _make_fake_client(self)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()

    def _run_to_context(self, auth, scheme="Negotiate"):
        """Drive auth_flow to the spnego.client call and return the context."""
        request = httpx2.Request("GET", "https://example.com/")
        flow = auth.auth_flow(request)
        first = next(flow)
        try:
            flow.send(
                httpx2.Response(
                    401,
                    headers={"WWW-Authenticate": scheme},
                    request=first,
                )
            )
        except StopIteration:
            pass
        return self.contexts[-1]

    def test_ntlm_fallback_negotiate_scheme_non_windows_uses_use_negotiate_option(self):
        """Non-Windows, ntlm_fallback=True, scheme=Negotiate, no creds →
        options=use_negotiate."""
        auth = api.HttpNegotiateAuth(ntlm_fallback=True, mutual_authentication=False)
        with mock.patch.object(api.sys, "platform", "linux"):
            ctx = self._run_to_context(auth, scheme="Negotiate")
        self.assertEqual(ctx.create_kwargs["options"], spnego.NegotiateOptions.use_negotiate)

    def test_ntlm_fallback_negotiate_scheme_non_windows_uses_negotiate_protocol(self):
        """Non-Windows, ntlm_fallback=True, scheme=Negotiate, no creds →
        protocol='negotiate'."""
        auth = api.HttpNegotiateAuth(ntlm_fallback=True, mutual_authentication=False)
        with mock.patch.object(api.sys, "platform", "linux"):
            ctx = self._run_to_context(auth, scheme="Negotiate")
        self.assertEqual(ctx.create_kwargs["protocol"], "negotiate")

    def test_force_ntlm_non_windows_uses_use_ntlm_option(self):
        """Non-Windows, scheme=NTLM (force_ntlm=True), no creds →
        options=use_ntlm."""
        auth = api.HttpNegotiateAuth(mutual_authentication=False)
        with mock.patch.object(api.sys, "platform", "linux"):
            ctx = self._run_to_context(auth, scheme="NTLM")
        self.assertEqual(ctx.create_kwargs["options"], spnego.NegotiateOptions.use_ntlm)

    def test_force_ntlm_non_windows_uses_ntlm_protocol(self):
        """Non-Windows, scheme=NTLM, no creds → protocol='ntlm'."""
        auth = api.HttpNegotiateAuth(mutual_authentication=False)
        with mock.patch.object(api.sys, "platform", "linux"):
            ctx = self._run_to_context(auth, scheme="NTLM")
        self.assertEqual(ctx.create_kwargs["protocol"], "ntlm")

    def test_no_ntlm_fallback_negotiate_non_windows_uses_gssapi(self):
        """Non-Windows, ntlm_fallback=False, scheme=Negotiate → options=use_gssapi."""
        auth = api.HttpNegotiateAuth(mutual_authentication=False)
        with mock.patch.object(api.sys, "platform", "linux"):
            ctx = self._run_to_context(auth, scheme="Negotiate")
        self.assertEqual(ctx.create_kwargs["options"], spnego.NegotiateOptions.use_gssapi)

    def test_no_ntlm_fallback_negotiate_non_windows_uses_kerberos_protocol(self):
        """Non-Windows, ntlm_fallback=False, scheme=Negotiate → protocol='kerberos'."""
        auth = api.HttpNegotiateAuth(mutual_authentication=False)
        with mock.patch.object(api.sys, "platform", "linux"):
            ctx = self._run_to_context(auth, scheme="Negotiate")
        self.assertEqual(ctx.create_kwargs["protocol"], "kerberos")

    def test_credentials_no_fallback_non_windows_uses_kerberos(self):
        """Explicit credentials, ntlm_fallback=False, non-Windows → plain Kerberos
        (NegotiateOptions(0), protocol='kerberos')."""
        auth = api.HttpNegotiateAuth(username="user", password="pass",
                                     mutual_authentication=False)
        with mock.patch.object(api.sys, "platform", "linux"):
            ctx = self._run_to_context(auth, scheme="Negotiate")
        self.assertEqual(ctx.create_kwargs["options"], spnego.NegotiateOptions(0))
        self.assertEqual(ctx.create_kwargs["protocol"], "kerberos")

    def test_ntlm_fallback_with_credentials_uses_use_negotiate_option(self):
        """ntlm_fallback=True with explicit credentials on Linux → use_negotiate so
        pyspnego tries Kerberos with those credentials and falls back to NTLM if the
        principal does not exist in the KDC."""
        auth = api.HttpNegotiateAuth(
            username="user", password="pass",
            ntlm_fallback=True, mutual_authentication=False
        )
        with mock.patch.object(api.sys, "platform", "linux"):
            ctx = self._run_to_context(auth, scheme="Negotiate")
        self.assertEqual(ctx.create_kwargs["options"], spnego.NegotiateOptions.use_negotiate)

    def test_credentials_with_ntlm_scheme_non_windows_uses_use_ntlm_option(self):
        """Explicit credentials + NTLM scheme on Linux → options=use_ntlm (bare tokens)."""
        auth = api.HttpNegotiateAuth(
            username="user", password="pass", mutual_authentication=False
        )
        with mock.patch.object(api.sys, "platform", "linux"):
            ctx = self._run_to_context(auth, scheme="NTLM")
        self.assertEqual(ctx.create_kwargs["options"], spnego.NegotiateOptions.use_ntlm)
        self.assertEqual(ctx.create_kwargs["protocol"], "ntlm")

    def test_credentials_with_ntlm_scheme_windows_uses_no_options(self):
        """Explicit credentials + NTLM scheme on Windows → options=NegotiateOptions(0)."""
        auth = api.HttpNegotiateAuth(
            username="user", password="pass", mutual_authentication=False
        )
        with mock.patch.object(api.sys, "platform", "win32"):
            ctx = self._run_to_context(auth, scheme="NTLM")
        self.assertEqual(ctx.create_kwargs["options"], spnego.NegotiateOptions(0))
        self.assertEqual(ctx.create_kwargs["protocol"], "ntlm")


# ---------------------------------------------------------------------------
# Server-side NTLM fallback in _retry_using_http_Negotiate_auth
# ---------------------------------------------------------------------------


class ServerSideNtlmFallbackTests(unittest.TestCase):

    def setUp(self):
        self.patch = _make_fake_client(self)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()

    def test_fallback_triggered_when_server_drops_negotiate(self):
        """When ntlm_fallback=True and the server responds to our initial
        Negotiate token with a 401 advertising only NTLM (no Negotiate token),
        the flow falls back to NTLM and completes the multi-leg exchange."""
        auth = api.HttpNegotiateAuth(ntlm_fallback=True, mutual_authentication=False)

        request = httpx2.Request("GET", "https://example.com/")
        flow = auth.auth_flow(request)

        # Step 1: initial request
        first_request = next(flow)

        # Step 2: server responds 401 with Negotiate (triggers spnego for Negotiate)
        negotiate_401 = _make_401(first_request, scheme="Negotiate")
        # This yields the request with Negotiate Authorization header
        negotiate_request = flow.send(negotiate_401)
        self.assertIn("Authorization", negotiate_request.headers)
        self.assertTrue(
            negotiate_request.headers["Authorization"].startswith("Negotiate ")
        )

        # Step 3: server drops Negotiate, advertises only NTLM (no token)
        # This should trigger the NTLM fallback path
        ntlm_only_401 = _make_401_multi(negotiate_request, ["NTLM"])
        ntlm_request = flow.send(ntlm_only_401)
        # Now we should have a request with NTLM Authorization
        self.assertIn("Authorization", ntlm_request.headers)
        self.assertTrue(
            ntlm_request.headers["Authorization"].startswith("NTLM "),
            "Expected NTLM Authorization header, got: {}".format(
                ntlm_request.headers.get("Authorization")
            )
        )

        # Step 4: server sends NTLM challenge
        ntlm_challenge = base64.b64encode(b"ntlm-challenge").decode("ascii")
        ntlm_challenge_401 = httpx2.Response(
            401,
            headers={"WWW-Authenticate": "NTLM {}".format(ntlm_challenge)},
            request=ntlm_request,
        )
        ntlm_auth_request = flow.send(ntlm_challenge_401)
        self.assertIn("Authorization", ntlm_auth_request.headers)

        # Step 5: server accepts — flow completes
        with self.assertRaises(StopIteration):
            flow.send(_make_200(ntlm_auth_request))

        # Two spnego.client calls: one for Negotiate, one for NTLM
        self.assertEqual(len(self.contexts), 2)
        negotiate_ctx = self.contexts[0]
        ntlm_ctx = self.contexts[1]
        self.assertEqual(ntlm_ctx.create_kwargs["protocol"], "ntlm")

    def test_fallback_not_triggered_when_ntlm_fallback_false(self):
        """When ntlm_fallback=False, a NTLM-only 401 (no Negotiate token)
        raises HTTPError — the code cannot continue the Negotiate handshake."""
        auth = api.HttpNegotiateAuth(mutual_authentication=False)

        request = httpx2.Request("GET", "https://example.com/")
        flow = auth.auth_flow(request)

        first_request = next(flow)
        negotiate_401 = _make_401(first_request, scheme="Negotiate")
        negotiate_request = flow.send(negotiate_401)

        # Server drops Negotiate, advertises only NTLM (no token) →
        # the Negotiate multi-leg loop gets no matching challenge and
        # raises HTTPError (not a fallback, ntlm_fallback=False).
        ntlm_only_401 = _make_401_multi(negotiate_request, ["NTLM"])
        with self.assertRaises(httpx2.HTTPError):
            flow.send(ntlm_only_401)

        # Only one spnego.client call (Negotiate only, no NTLM fallback)
        self.assertEqual(len(self.contexts), 1)

    def test_fallback_not_triggered_when_server_sends_negotiate_token(self):
        """When server sends a Negotiate token (normal multi-leg), fallback
        is NOT triggered even with ntlm_fallback=True."""
        auth = api.HttpNegotiateAuth(ntlm_fallback=True, mutual_authentication=False)

        request = httpx2.Request("GET", "https://example.com/")
        flow = auth.auth_flow(request)

        first_request = next(flow)
        negotiate_401 = _make_401(first_request, scheme="Negotiate")
        negotiate_request = flow.send(negotiate_401)

        # Server responds with a Negotiate challenge token (normal multi-leg)
        challenge_b64 = base64.b64encode(b"challenge").decode("ascii")
        negotiate_challenge = httpx2.Response(
            401,
            headers={"WWW-Authenticate": "Negotiate {}".format(challenge_b64)},
            request=negotiate_request,
        )
        # This should continue the Negotiate exchange, not fall back to NTLM
        second_request = flow.send(negotiate_challenge)
        self.assertIn("Authorization", second_request.headers)
        self.assertTrue(
            second_request.headers["Authorization"].startswith("Negotiate "),
            "Expected to continue Negotiate, not fall back to NTLM"
        )
        with self.assertRaises(StopIteration):
            flow.send(_make_200(second_request))

        # Only one spnego.client call — no NTLM context created
        self.assertEqual(len(self.contexts), 1)
