Usage Guide
===========

The public API consists of :class:`httpx2_negotiate_sspi.HttpNegotiateAuth`.
It works with both :class:`httpx2.Client` and :class:`httpx2.AsyncClient`.

Configuration options
---------------------

``username`` / ``password``
   Explicit credentials. Both must be provided together; if either is omitted
   the current session credentials (Windows SSPI logon session or Kerberos
   ticket cache) are used for single sign-on.

``domain``
   NT domain name for explicit credentials. Defaults to ``"."`` (local
   account). When set to something other than ``"."`` and the username does not
   already contain ``\\`` or ``@``, the domain is prepended as
   ``DOMAIN\\username``.

``service``
   Kerberos service class used to build the SPN. Defaults to ``"HTTP"``.

``host``
   The SPN host to use. Pass a string to use the same host for every request.
   Pass a ``{"host": "spn-host"}`` or ``{"host:port": "spn-host"}`` mapping to
   override per-host or per-port. Requests with no matching key fall back to
   ``request.url.host`` (and ``canonicalize_hostname`` applies). When a string
   is given, DNS canonicalization is skipped regardless of
   ``canonicalize_hostname``.

``delegate``
   Enables credential delegation (``ISC_REQ_DELEGATE`` / GS2 delegation).
   Only enable this when the remote service is trusted to act on the caller's
   behalf (double-hop scenarios).

``mutual_authentication`` *(default: True)*
   Require the server to prove its identity. When ``True`` (the default), the
   auth flow raises :exc:`~httpx2_negotiate_sspi.MutualAuthenticationError` if
   the server does not send a valid final authentication token.

   **NTLM cannot prove the server's identity.** Set this to ``False`` when
   authenticating against NTLM-only endpoints:

   .. code-block:: python

      auth = HttpNegotiateAuth(mutual_authentication=False)

``canonicalize_hostname`` *(default: False)*
   Resolve the SPN hostname through DNS (``AI_CANONNAME``) to follow CNAME
   records. Disabled by default because an attacker who controls DNS can
   choose the SPN. Enable only when CNAME following is required:

   .. code-block:: python

      auth = HttpNegotiateAuth(canonicalize_hostname=True)

``allowed_hosts`` *(default: None)*
   When provided, authentication is only attempted for requests whose URL
   matches at least one pattern in the list. Requests to non-matching hosts
   are passed through without any ``Authorization`` header. Must not be empty
   if provided.

   Accepted pattern forms:

   - ``"*"`` - match every host
   - ``"*.example.com"`` - any subdomain of example.com (and example.com itself)
   - ``"host"`` - exact hostname, any port
   - ``"host:port"`` - exact hostname and a specific port
   - ``"https://host"`` - hostname on port 443

   Use this when a single auth object is shared across multiple clients and
   authentication should only be sent to known internal hosts:

   .. code-block:: python

      # Only authenticate to these specific hosts
      auth = HttpNegotiateAuth(
          allowed_hosts=["intranet.corp", "*.corp", "api.corp:8443"],
          mutual_authentication=False,
      )

``include_port_in_spn`` *(default: False)*
   When ``True``, appends ``:port`` to the SPN host when the request uses a
   non-standard port. For example, a request to ``https://app.corp:9443/api``
   generates SPN ``HTTP/app.corp:9443`` instead of ``HTTP/app.corp``.

   Has no effect when ``host=`` is an explicit string or the mapping provides
   a match for the request host (those return early before the port suffix is
   applied).

   .. code-block:: python

      # SPN becomes HTTP/app.corp:9443 for non-standard ports
      auth = HttpNegotiateAuth(include_port_in_spn=True)

``ntlm_fallback`` *(default: False)*
   Enables automatic fallback from Kerberos (Negotiate) to NTLM when the
   server rejects the Negotiate token. Requires ``mutual_authentication=False``
   because NTLM cannot prove the server's identity.

   Two behaviors are enabled when set to ``True``:

   - **Server-side**: if the server returns 401 with no Negotiate continuation
     token but with an NTLM challenge, the client automatically retries with
     NTLM.
   - **Client-side (Linux/macOS)**: when no explicit credentials are provided,
     uses pyspnego's NegotiateProxy (``use_negotiate``) which tries GSSAPI
     then Python NTLM.

   .. code-block:: python

      # Fall back from Kerberos to NTLM if the server rejects the Negotiate token
      auth = HttpNegotiateAuth(
          username="svc-account",
          password="hunter2",
          ntlm_fallback=True,
          mutual_authentication=False,
      )

Security: always use HTTPS
--------------------------

HTTP Negotiate authenticates only the initial handshake. It does not protect
the content of subsequent requests or responses. On plain HTTP there is also no
TLS channel binding, which makes relay attacks easier.

The library logs a ``WARNING`` when the request URL scheme is ``http``.

Mutual authentication
---------------------

With ``mutual_authentication=True`` (the default) the library verifies that:

1. The SPNEGO context is ``complete`` after the final server token.
2. The ``mutual_auth`` flag is set in the negotiated context attributes.

If either check fails, :exc:`~httpx2_negotiate_sspi.MutualAuthenticationError`
is raised. This is a subclass of :exc:`httpx2.HTTPError`.

When the server advertises only ``NTLM``, the library raises
:exc:`~httpx2_negotiate_sspi.MutualAuthenticationError` at scheme selection,
before ``spnego.client`` is called and before any credential token is
generated or sent. This means a malicious server advertising only NTLM cannot
obtain the user's credential-derived response.

Set ``mutual_authentication=False`` for NTLM-only endpoints where you accept
this limitation:

SPN and hostname canonicalization
----------------------------------

The SPN is constructed as ``<service>/<host>``, e.g. ``HTTP/server.contoso.com``.

- If ``host=`` is provided, it is always used as-is.
- If ``canonicalize_hostname=False`` (the default), ``request.url.host`` is
  used directly.
- If ``canonicalize_hostname=True``, the host is resolved through
  ``socket.getaddrinfo(..., AI_CANONNAME)``. The original host is used as a
  fallback if DNS fails.

.. code-block:: python

   from httpx2_negotiate_sspi import HttpNegotiateAuth

   # String: use the same SPN host for every request
   auth = HttpNegotiateAuth(host="adfs.contoso.com")

   # Mapping: different SPN hosts per hostname or port
   auth = HttpNegotiateAuth(
       host={
           "app.corp": "spn.corp",
           "app.corp:8443": "spn8443.corp",
       }
   )

   # Follow CNAME records (applies when host= is not set or the map has no match)
   auth = HttpNegotiateAuth(canonicalize_hostname=True)

Channel binding and Extended Protection
---------------------------------------

When the ``httpx2`` transport exposes an SSL object in the response extensions,
the library automatically derives a ``tls-server-end-point`` channel binding
token from the TLS peer certificate (RFC 5929).

The hash algorithm follows RFC 5929 §4.1: use the hash of the certificate's
signature algorithm, promoting MD5 and SHA-1 to SHA-256.

This enables interoperability with services that enforce Extended Protection
for Authentication (IIS, ADFS). No configuration is required; the channel
binding is included automatically over HTTPS and omitted over plain HTTP.

Challenge-response behavior
---------------------------

- ``Connection: Keep-Alive`` is added to outgoing requests.
- ``Negotiate`` is attempted before ``NTLM`` when both are advertised.
- An existing ``Authorization`` header suppresses automatic retries.
- Cookies set on challenge responses are copied to retry requests.
- The handshake is capped at five rounds; exceeding the limit raises
  :exc:`httpx2.HTTPError`.

Failure modes
-------------

- If the server does not advertise ``Negotiate`` or ``NTLM``, the auth flow
  stops without retrying.
- If mutual authentication is required but the server does not prove its
  identity, :exc:`~httpx2_negotiate_sspi.MutualAuthenticationError` is raised.
- If the SPNEGO backend (SSPI or GSSAPI) is unavailable,
  :exc:`httpx2.HTTPError` is raised with a hint about the missing dependency.
- If the server returns an invalid challenge sequence,
  :exc:`httpx2.HTTPError` is raised.

Configuration reference
-----------------------

.. list-table::
   :header-rows: 1
   :widths: 28 12 60

   * - Parameter
     - Default
     - Description
   * - ``username``
     - ``None``
     - Explicit username. Must be paired with ``password``.
   * - ``password``
     - ``None``
     - Explicit password. Must be paired with ``username``.
   * - ``domain``
     - ``"."``
     - NT domain for explicit credentials.
   * - ``service``
     - ``"HTTP"``
     - Kerberos service class used to build the SPN.
   * - ``host``
     - ``None``
     - SPN host override. Accepts a string or a ``{"host": "spn-host"}`` mapping.
   * - ``delegate``
     - ``False``
     - Enable credential delegation (double-hop scenarios).
   * - ``mutual_authentication``
     - ``True``
     - Require the server to prove its identity. Set to ``False`` for NTLM endpoints.
   * - ``canonicalize_hostname``
     - ``False``
     - Resolve SPN hostname through DNS to follow CNAME records.
   * - ``allowed_hosts``
     - ``None``
     - Restrict authentication to a list of host patterns. Requests to other hosts are passed through unchanged.
   * - ``include_port_in_spn``
     - ``False``
     - Append ``:port`` to the SPN host for non-standard ports.
   * - ``ntlm_fallback``
     - ``False``
     - Fall back from Kerberos to NTLM when the server rejects the Negotiate token. Requires ``mutual_authentication=False``.
