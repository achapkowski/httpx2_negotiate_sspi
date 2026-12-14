# Changelog

All notable changes to this project are documented here.

## [3.0.1] - 2026-11-11

### Security

- **NTLM fail-secure with `mutual_authentication=True`.** Previously the full
  NTLM three-way handshake completed before `MutualAuthenticationError` was
  raised, allowing a malicious server to obtain the user's NTLMv2 response for
  relay or offline attack. The error is now raised at scheme selection, before
  `spnego.client` is called and before any credential token is generated or
  sent.

### Added

- **PEP 770 SBOM in wheel.** The build workflow now fetches the repository's
  dependency graph SBOM from the GitHub API and injects it into the wheel at
  `.dist-info/sboms/httpx2_negotiate_sspi.spdx.json`. The SBOM is also
  uploaded as a separate build artifact.

### Fixed

- Docs: Python minimum version corrected from 3.10 to 3.11
  (`getting-started.rst`).
- Docs: `usage.rst` mutual-authentication section now describes the actual
  fail-secure mechanism instead of the superseded `complete=True`/`mutual_auth`
  flag explanation.

## [3.0.0] - 2026-11-10

### Security

- **CWE-295 fix: Mutual authentication now enforced by default.** Previously
  the SSPI context requested `ISC_REQ_MUTUAL_AUTH` but any non-401 response
  ended the flow without verifying that the server actually proved its identity.
  A missing or invalid final token is now caught and raises
  `MutualAuthenticationError`. The `context_attr & ISC_RET_MUTUAL_AUTH` flag
  is also checked, because NTLM can set `authenticated=True` with no server
  proof.

- **SPN canonicalization disabled by default.** DNS canonicalization
  (`AI_CANONNAME`) previously ran on every request with no opt-out. An attacker
  who controls DNS could choose the SPN. The new default
  `canonicalize_hostname=False` uses the request hostname directly. Set
  `canonicalize_hostname=True` to restore CNAME following.

- **RFC 5929 §4.1 channel-binding hash selection.** The `tls-server-end-point`
  channel binding previously always used SHA-256. It now uses the hash of the
  certificate's signature algorithm (SHA-384 for a SHA-384 certificate, etc.),
  promoting MD5 and SHA-1 to SHA-256 per the RFC.

- **HTTP warning.** A `logging` warning is emitted when the URL scheme is
  `http`, because HTTP Negotiate does not protect content and channel binding
  is unavailable.

### Added

- `MutualAuthenticationError(httpx2.HTTPError)`: raised when the server does
  not prove its identity and `mutual_authentication=True`.
- `HttpNegotiateAuth(mutual_authentication=True)` parameter.
- `HttpNegotiateAuth(canonicalize_hostname=False)` parameter.

### Changed

- **Backend replaced.** `pywin32` (`sspi`, `sspicon`, `win32security`,
  `pywintypes`) replaced by `pyspnego`. The package now works on Windows
  (SSPI), Linux and macOS (GSSAPI/Kerberos).
- **Async no longer blocks the event loop.** `async_auth_flow` now runs
  SSPI/GSSAPI calls and DNS lookups in `asyncio.to_thread`.
- The `tls-server-end-point` channel binding is now passed to `pyspnego` as a
  `GssChannelBindings` object instead of being packed manually.

### Breaking changes

- `mutual_authentication=True` is now the default. NTLM users must set
  `mutual_authentication=False` because NTLM cannot prove the server's
  identity.
- `canonicalize_hostname=False` is now the default. Users who relied on CNAME
  following must set `canonicalize_hostname=True`.
- `pywintypes.error` is no longer raised; `spnego.exceptions.SpnegoError` is
  wrapped in `httpx2.HTTPError`.
- `pywin32` is no longer a dependency. `pyspnego` and `sspilib` (Windows) are
  required instead. `pyspnego[kerberos]` is now installed automatically on
  Linux/macOS via a platform marker; system Kerberos libraries must still be
  present (`libkrb5-dev` / `brew install krb5`).
- The internal `_auth_info` attribute changed from `tuple[str, str, str]` to
  `tuple[str, str]` (domain is now baked into the username).

## [2.0.2] - 2026

Initial public release.
