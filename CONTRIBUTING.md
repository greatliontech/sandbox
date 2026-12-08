# Contributing to `sandbox`

Thank you for your interest in contributing to `sandbox`.

## Contract First

Observable isolation guarantees, the tier ladder, world-resolution rules,
lifetime ties, and accounting contracts are specified in
[`docs/specs/sandbox.md`](docs/specs/sandbox.md). Implementation internals are
documented in [`docs/architecture.md`](docs/architecture.md). Behavior changes
must keep the specification and tests synchronized.

## Development Workflow

Run formatting, the cross-OS vet matrix, race-enabled tests, and fuzz smoke
tests before opening a pull request:

```sh
gofmt -l .
for target in \
  linux/amd64 linux/arm64 linux/386 linux/arm \
  darwin/arm64 darwin/amd64 \
  windows/amd64 windows/arm64 windows/386 \
  freebsd/amd64; do
  GOOS=${target%/*} GOARCH=${target#*/} CGO_ENABLED=0 go vet ./...
done
go test -race -count=1 ./...
```

On Linux hosts with systemd user delegation, run the full Strong-row, Landlock,
and cgroup test suite with mandatory capability assertions (matching CI):

```sh
systemd-run --user --scope -q -p Delegate=yes env \
  SANDBOX_TEST_REQUIRE_USERNS=1 \
  SANDBOX_TEST_REQUIRE_CGROUPS=1 \
  SANDBOX_TEST_REQUIRE_LANDLOCK=1 \
  go test -race -count=1 -timeout=20m ./...
```

Fuzz targets can be exercised locally:

```sh
go test -run='^$' -fuzz='^FuzzParseMountinfoAndCovers$' -fuzztime=5s ./internal/nslinux
go test -run='^$' -fuzz='^FuzzSpecValidation$' -fuzztime=5s .
```

## Guidelines

- Keep `sandbox` 100% pure Go (zero cgo) on every platform.
- Preserve fail-closed, all-or-nothing delivery: never approximate a bound or
  silently drop a requested isolation guarantee.
- Keep exported sentinel errors as `const` values of `Error` and avoid
  unnecessary mutable package-level globals.
- Add regression tests (and fuzz seeds/assertions for parser boundaries) for
  every fix or behavioral change.
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`fix:`,
  `feat:`, `docs:`, `test:`, `refactor:`, `chore:`).
