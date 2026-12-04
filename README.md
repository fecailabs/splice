# splice

A fast, dependency-free HTTP response-header injection scanner. splice injects carriage
return and line feed sequences into every query and body parameter and confirms the
vulnerability by locating a uniquely marked header it planted in the response.

## Features

- Detection of CRLF injection / HTTP response splitting in the URL path and in query and
  body parameters.
- Open-redirect detection via an injected `Location` header, and a `Set-Cookie` injection
  check, both confirmed in the response headers.
- Requests pinned to HTTP/1.1, since response splitting is an HTTP/1.1 behaviour an HTTP/2
  connection would hide.
- Twelve encoding variants of the carriage-return and line-feed sequence: plain and
  upper-case, tab-prefixed, fragment- and query-prefixed, line-feed- and carriage-return
  only, unicode overlong (`%e5%98%8a%e5%98%8d`), and single, double and triple
  percent-encoded forms, to pass naive filters and multi-decode layers.
- Confirmation by planting a uniquely named header and finding it reflected in the
  response headers, plus a `Set-Cookie` injection variant, which eliminates the guesswork
  of body-only heuristics.
- Raw injection that preserves the exact payload encoding instead of letting the URL
  encoder rewrite it.
- Selectable parameters, repeatable headers, cookies, method override, proxy, insecure
  TLS, concurrency and per-worker delay.
- Human-readable and JSON output.
- A single static binary with no third-party dependencies.

## Install

```bash
go install github.com/fecailabs/splice@latest
```

Or build from source:

```bash
git clone https://github.com/fecailabs/splice
cd splice
go build -o splice .
```

## Usage

```bash
splice "https://target.example/redirect?url=home&lang=en"
```

Read targets from standard input:

```bash
cat urls.txt | splice
```

Test body parameters:

```bash
splice -d "next=/home&ref=a" "https://target.example/go"
```

### Options

| Flag | Description |
| --- | --- |
| `-d` | Request body; enables POST parameter testing |
| `-X` | HTTP method override |
| `-H` | Custom header, repeatable |
| `-b` | Cookie header |
| `-p` | Comma-separated parameters to test (default: all) |
| `-c` | Concurrent requests (default 30) |
| `-t` | Per-request timeout in seconds (default 10) |
| `-delay` | Milliseconds between requests per worker |
| `-k` | Skip TLS certificate verification |
| `-proxy` | HTTP or SOCKS proxy URL |
| `-a` | User-Agent |
| `-json` | Write results as JSON |
| `-o` | Write output to a file |
| `-nc` | Disable coloured output |
| `-q` | Suppress the banner |
| `-version` | Print the version and exit |

## Scope

splice is for authorised security testing and research. Only test applications you own or
are explicitly permitted to assess.

## License

MIT, see [LICENSE](LICENSE).
