# Changelog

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
