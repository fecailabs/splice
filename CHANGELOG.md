# Changelog

## 0.3.0

- Added request-header CRLF injection: a raw HTTP/1.1 socket sender (plain and TLS) places
  real carriage-return and line-feed bytes into request headers (Referer, X-Forwarded-For,
  X-Forwarded-Host, User-Agent) that a normal client would reject, and confirms the planted
  header by scanning the raw response header block.

## 0.2.0

- Added URL path injection, the most common CRLF surface, alongside query and body
  parameters.
- Added open-redirect detection via an injected `Location` header, and a `Set-Cookie`
  injection check.
- Pinned requests to HTTP/1.1 (disabling HTTP/2 negotiation), since response splitting is an
  HTTP/1.1 phenomenon that an HTTP/2 connection silently hides.
- Added no-space and tab header-separator forms and double-CRLF and null-prefixed encoding
  variants.

## 0.1.0

Initial release.

- HTTP response-header injection (CRLF) detection across query and body parameters.
- Twelve carriage-return and line-feed encoding variants, including plain, upper-case,
  tab-prefixed, fragment- and query-prefixed, unicode overlong and single, double and
  triple percent-encoded forms.
- Confirmation by locating the uniquely marked injected header in the response, including
  a Set-Cookie injection variant.
- Raw injection that preserves the exact payload encoding rather than re-encoding it.
- Selectable parameters, repeatable headers, cookies, method override, proxy and insecure TLS.
- Concurrent scanning with per-worker delay.
- Human-readable and JSON output.
