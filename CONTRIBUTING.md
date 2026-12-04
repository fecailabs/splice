# Contributing

Contributions are welcome. Please open an issue to discuss significant changes before
sending a pull request.

## Development

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

`gofmt -l .` must print nothing and `go vet ./...` must pass before a pull request.

## Structure

- `internal/cli` parses flags, standard input and targets.
- `internal/httpx` is the HTTP client and exposes response headers.
- `internal/payload` builds carriage-return and line-feed probes with a unique marker header.
- `internal/scan` injects probes without re-encoding and confirms the marker header in the response.
- `internal/output` renders human-readable and JSON findings.

Add a carriage-return and line-feed encoding variant in `internal/payload`, and cover the
injection and detection logic with a test.

## Scope

splice is for authorised security testing and research. Only test applications you own or
are explicitly permitted to assess.
