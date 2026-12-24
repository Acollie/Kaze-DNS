# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

KazeDNS is a small ad-blocking DNS forwarder (UDP and TCP) with an HTTP admin API and Prometheus metrics.

## Commands

```bash
go build -o kazedns      # plain "go build" names the binary dns-server, after the module
./kazedns -listen 127.0.0.1:5353 -api-listen 127.0.0.1:2113   # no root needed
go vet ./...
go test -race ./...
go test ./blocklist -run 'Test_BlockList/add_item'     # one subtest (spaces become underscores)
docker build -t kazedns .
```

CI (`.github/workflows/go.yml`) runs build, vet and race tests for pushes and PRs to `master`. No linter is configured. Tests need no network access: they use a local fake upstream.

## Architecture

The module path is `dns-server`, so internal imports are `dns-server/blocklist` and so on.

- `main.go` parses the configuration and runs the servers until a signal or a server failure. Each flag gets a `KAZE_*` environment variable automatically.
- `blocklist/` holds three sets behind one lock: `custom` (flags and API), `sources` (one set per downloaded list, replaced whole on refresh) and `allow`, which wins. `default.go` downloads and parses lists; there is one `Refresh` goroutine per source. `groups.go` adds rules for client ranges; `state.go` saves API changes and `pause.go` suspends blocking.
- `resolver/` owns the `Handler`, which serves DNS (`resolver.go`) and the HTTP API (`api.go` for routes and access control, `add.go`, `get.go`, `remove.go`, `pause.go`) from the same blocklist. `local.go` answers local names and their reverse lookups. `upstream.go` has the plain, DNS-over-TLS and DNS-over-HTTPS upstreams, and `querylog.go` the query log with its `/queries` and `/stats`. `cache.go` is the reply cache.
- `metrics/` declares the Prometheus counters, registered globally through `promauto`.

## Behaviour to preserve

- `DNSResolver` always writes a reply. Order: local names, blocklist, cache, upstream.
- The cache holds upstream replies unfiltered. `relay` checks the CNAME chain of fresh and cached replies alike, so rule changes and pauses apply to cached names. An allowed name in the chain clears the names after it. Cached replies are shared by all clients, so never cache a decision that depends on the client.
- `BlockedFor` runs the client group's rules over the whole chain first, then the shared rules. A pause and the API affect only the shared ones. Sources in `groupOnly` must stay out of every shared lookup.
- Queried names are private. They belong in the in-memory query log, or in the log output with `-log-queries`, but not in error messages or Prometheus labels. `/queries` and `/stats` must stay behind `protect`.
- Statistics are computed from the query log, whose fixed size is what bounds memory.
- EDNS is hop-by-hop. `forward` sends its own OPT record and strips the upstream's; cached messages have none; `reply` adds one only if the client sent one, and truncates for UDP.
- Anything in a query that changes the upstream's answer must be in `cacheKey`.
- Encrypted upstreams verify certificates and are never retried in plain text. Unencrypted upstreams in the same list are ordered last and never become the preferred one.
- An upstream given by host name needs its IP address too: resolving it could loop back to this server.
- Plain upstreams use the client's transport, so a TCP retry of a truncated reply gets the full answer.
- Removing a name that a downloaded list blocks puts it on the allowlist; otherwise the next refresh would block it again.
- Every change to `custom` or `allow` goes through `change`, which saves it and undoes it if saving fails. The file is written without holding `mu`, so queries never wait for the disk.
- The state file holds the last decision per entry, not the whole sets: configured entries and downloaded lists stay out of it. `UseState` runs after the configured entries are added and overrides them.
- `blocked` ignores a pause and `Blocked`/`BlockedFor` respect it; changes made during a pause need the former.
- Changing the blocklist or pausing over HTTP needs POST, and either the token or, if none is set, a loopback client that uses a loopback `Host` (against DNS rebinding).

## Limitations

- The hosts and groups files are read only at startup, and a pause does not survive a restart.
- `dns_failures_total` counts each failed upstream attempt and also each query that failed completely.
- The Dockerfile's `golang` tag must be kept in step with `go.mod`.
