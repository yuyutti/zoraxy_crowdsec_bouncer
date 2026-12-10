# Local verification and isolated E2E

Run from the repository root with Go 1.26.11+, Node.js, Python 3, GNU make,
Bash and jq. `-race` needs a supported C compiler (GCC/Clang on Linux; a MinGW
compiler on Windows). Go source uses gofmt; sample YAML uses four spaces.

```sh
go test ./...
go test -race ./...
go vet ./...
go test ./... -coverprofile=coverage.out
go build ./...
go test ./mod/decisions -run '^$' -bench . -benchmem
go run . -introspect
python3 tools/check_introspection.py
make -n test-env-ready
make -n -j8 test-env-ready
node --test tools/ui.test.cjs
go install honnef.co/go/tools/cmd/staticcheck@v0.8.2
staticcheck ./...
go install golang.org/x/vuln/cmd/govulncheck@v1.9.0
govulncheck ./...
go test ./mod/utils -run '^$' -fuzz FuzzIPResolver -fuzztime 10s
go test ./mod/zoraxy_plugin -run '^$' -fuzz FuzzSniffPayload -fuzztime 10s
go test ./mod/dynamiccapture -run '^$' -fuzz FuzzBlockRequest -fuzztime 10s
```

The package tests use injected clocks, httptest servers, a temporary plugin process
and synthetic stream fetches. The Docker tests exercise the real CrowdSec Local API.
The UI tests execute the actual script with a small DOM test double. Browser visual
acceptance and Cloudflare routes require separate verification.

`GetBan` returns a defensive model copy. The request path uses `LookupBan`, a value
result with no allocations. Benchmark both APIs separately. Hit and miss lookups use the prefix index;
expiry checking does not scan all decisions. Expiry maintenance uses a heap and
coalesces stale events. A prefix with many expired candidates can require scanning
that prefix's candidates until the periodic sweep removes them.

## Large caches

`BenchmarkDecisionScale` exercises construction, IPv4 and IPv6 hits, a CIDR
hit, a miss, and deletion batches at 600,000 and 1,000,000 synthetic Decision
IDs. Copy the benchmark unchanged to the v1.2.4-2 checkout and run both with
the same Go toolchain. Keep other builds off the test machine while benchmarking.

```sh
go test ./mod/decisions -run '^$' -bench 'BenchmarkDecisionScale/.*/Build$' -benchtime=1x -benchmem
go test ./mod/decisions -run '^$' -bench 'BenchmarkDecisionScale/.*/(IPv4|IPv6|CIDR|Miss|Delete1000)$' -benchtime=300ms -benchmem
python tools/decision_load.py /path/to/previous-binary /path/to/candidate-binary
```

The Python runner uses `psutil` to record process CPU and sampled resident
memory. It serves identical loopback LAPI responses to the real binaries and
measures initial and recovery full pulls, a delta and concurrent sniff latency.
It checks that the already cached BAN remains enforced during replacement. This
fixture measures Bouncer cost. CrowdSec database latency and production hardware
need their own measurements.

## Docker E2E

Use an isolated Linux runner with Docker Compose, IPv6 bridge support and the
listed tools. All published test ports bind to 127.0.0.1. The preloaded fixture uses the modern ActiveOrigins schema, so the test-only
container sets CFGUPGRADE=false to prevent a missing version marker being treated
as a 3.0.7 migration. Production upgrade settings are not changed. The default stack does
not mount Docker's socket. An IPv6 failure is an error, not a passed test.

```sh
make e2e
# After review, stop only this test stack:
docker compose --profile e2e down
```

This builds a Linux plugin, creates a test LAPI key without printing it, writes
private local config, applies the fork Plugin ID to `protected`, starts a static
dual-stack client, and runs `tools/e2e.py`. The script uses HTTPS with local test-certificate verification disabled and explicit
localhost SNI via curl --connect-to; it does not follow the global HTTP redirect
and mistake it for an upstream response. It checks curl's actual local
IPv4/IPv6 addresses separately, unbanned upstream access, 403 default, forged
headers, 418 Evil, removal, expiry during an outage, recovery, missing custom page
fallback and public UI/RPC isolation. The real LAPI sequence compares `new` and
`deleted` Decision IDs with the default and `dedup=false`, and checks exact ID
deletion followed by IP deletion while the same plugin process polls deltas.
It restores config and removes only decisions
with its unique run-specific reason/IDs. It never calls `decisions delete --all`.
This is an executable runner, **not a record of an already completed Docker run**.

The default `zoraxydocker/zoraxy:v3.2.9` exercises the legacy payload. For a pinned
resolved-client-ip source build:

```sh
docker build -f tools/Dockerfile.zoraxy-test -t zoraxy-bouncer-e2e:resolved .
ZORAXY_IMAGE=zoraxy-bouncer-e2e:resolved make e2e
```

The Dockerfile pins Zoraxy commit
`cde44510c6e4e22e2b108314cfa1b659eb4f550f` and copies its matching upstream container
entrypoint. The older base entrypoint passes a removed -webfm flag, so it must
not be paired with the newer binary. `.github/workflows/E2E.yml` offers both variants via workflow_dispatch and as a required reusable CI job.
Run it explicitly on a suitable runner; its hosted results are separate from the earlier local Windows snapshot.
The workflow itself and the pinned source container still require their first
Docker acceptance run. Ports must not already belong to other services.

Additional operational acceptance: observe `syncing -> ready -> degraded -> ready`
in the authenticated Zoraxy management UI, verify a normal empty snapshot, check
tags/groups in each Zoraxy version, confirm real Linux SIGTERM and shutdown of all
helper goroutines, and test an actual Cloudflare path and the logging pipeline's
native IP consistency. A unit header fixture does not prove Cloudflare acceptance.
Onboarding pass-through and plugin process-unavailable behavior are different:
Zoraxy may skip an unavailable plugin. Configuration errors are explicit startup
errors; there is no claim that a dead plugin can force Zoraxy to block.

## Distribution builds

The release workflow builds Linux 386, amd64, arm/v7, arm64, mipsle and riscv64,
and Windows amd64, with CGO_ENABLED=0 and matching asset names. It first calls the
same CI workflow used by PRs, checks the release tag, and publishes only after
verification, both Docker E2E variants and every binary build succeed. Assets are
uploaded to a draft, verified, then made public. Normal main pushes do not publish.
Introspection runs before config or external client initialization. No deployment,
production restart, firewall change, upstream push or release publication is part
of this verification.

Hosted fuzz jobs use `-fuzztime 1000000x -parallel 4 -timeout 5m` for each target,
requiring one million executions rather than stopping on an elapsed-time deadline.
A hosted timed run returned only `context deadline exceeded` at its fuzztime limit;
[Go issue 75804](https://github.com/golang/go/issues/75804) documents this class of
fuzz deadline failure. This is consistent with that engine issue, not proof of its
exact cause in our runner. The count form is documented by
[cmd/go](https://pkg.go.dev/cmd/go#hdr-Testing_flags). Exit codes remain mandatory;
no failure string is suppressed or converted to success.
