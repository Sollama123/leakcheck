# Contributing to leakcheck

Bug reports, missed key formats and false alarms are welcome as
[issues](https://github.com/Sollama123/leakcheck/issues/new/choose). **Never paste
a real key**, not even a revoked one: describe its shape instead, for example
"`abc_` and then 32 letters and digits".

## Development

```sh
gofmt -l .
go vet ./...
go test ./...
go test -fuzz=FuzzPatchHandler -fuzztime=30s ./internal/scan   # also FuzzCompileGlob
go test -fuzz=FuzzScanLine -fuzztime=30s ./internal/patterns
go run . .                                                     # must be clean
```

CI runs the tests on Linux, macOS and Windows, with Go 1.22 and with Git 2.25.

Add a rule as one entry in
[`internal/patterns/patterns.go`](internal/patterns/patterns.go) with a positive
and a negative test; the tests fail without both. Build fake keys at run time so
the repository never contains one. `internal/scan/corpus_test.go` is the
labelled precision and recall corpus.

Releases: set `scan.Version`, add the matching `CHANGELOG.md` section (it becomes
the release notes) and push a `v*` tag. A suffix such as `-beta.1` marks a pre-release.
