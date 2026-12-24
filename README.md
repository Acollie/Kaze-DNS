# 🌬️ KazeDNS

KazeDNS is a small ad-blocking DNS server for a home or small network, written in Go. It answers blocked names itself and forwards everything else to the upstream resolvers you choose.

## ✨ Features

- DNS over UDP and TCP
- Blocklists from URLs or files, reloaded daily, plus your own blocked and allowed domains
- Immediate answers for blocked names (`0.0.0.0` and `::`), so pages do not wait for a timeout
- Catches trackers hidden behind another name (CNAME cloaking)
- Names for your own devices, such as `nas.home`
- A pause button for when blocking breaks a site
- A cache that respects record TTLs
- Failover between upstream resolvers, with optional encryption (DNS over TLS and HTTPS)
- Different rules for different devices
- A query log and statistics, kept in memory only
- An HTTP API to change the blocklist while running, with changes kept across restarts
- Prometheus metrics

## 🚀 Getting started

You need the Go version in `go.mod` or later.

```bash
git clone https://github.com/Acollie/KazeDNS.git
cd KazeDNS
go build -o kazedns
sudo ./kazedns -state kazedns-state.json
```

`-state` is the file that keeps blocklist changes you make over HTTP; without it they are lost on restart. Port 53 usually needs root. To try it without, use another port:

```bash
./kazedns -listen 127.0.0.1:5353
dig @127.0.0.1 -p 5353 example.com
```

Then set your router or devices to use the machine's IP address as their DNS server. Queries are answered as soon as the server starts; blocking begins when the lists have loaded, normally a few seconds later.

**Do not expose port 53 to the internet.** KazeDNS answers anyone who can reach it, and open resolvers are abused for attacks.

### Docker

```bash
docker build -t kazedns .
docker run -d --name kazedns --restart unless-stopped \
  -p 53:53/udp -p 53:53/tcp -p 2112:2112 \
  -v kazedns:/data \
  -e KAZE_API_TOKEN=change-me \
  kazedns
```

The `kazedns` volume keeps blocklist changes made over HTTP when the container is replaced. Changing the blocklist or reading the query log over HTTP needs a token in Docker, because requests from the host do not reach the container over loopback.

Docker can also hide which device sent a query: with Docker Desktop, rootless Docker, or some IPv6 setups, every client can appear as one Docker address. Rules for particular devices and per-client statistics then do not work. `GET /stats` shows the addresses KazeDNS sees. If they are wrong on a Linux host, use `--network host` instead of the `-p` options.

## ⚙️ Configuration

Every flag can also be set as an environment variable: `-api-listen` is `KAZE_API_LISTEN`. Flags win.

| Flag | Default | Meaning |
| --- | --- | --- |
| `-listen` | `:53` | DNS address, UDP and TCP |
| `-upstreams` | `8.8.8.8,1.1.1.1` | Resolvers to forward to; see [Encrypted upstreams](#encrypted-upstreams) |
| `-blocklists` | [StevenBlack hosts](https://github.com/StevenBlack/hosts) | URLs or file paths; empty for none |
| `-refresh` | `24h` | Time between blocklist reloads; `0` loads them once |
| `-block` | | Extra domains to block |
| `-allow` | | Domains never to block |
| `-groups` | | JSON file with [rules for particular devices](#rules-for-particular-devices) |
| `-state` | | File that keeps blocklist changes made over HTTP; `/data/state.json` in Docker |
| `-hosts` | | Local names, as `name=ip` |
| `-hosts-file` | | Hosts file with local names |
| `-cache-size` | `10000` | Maximum cached replies; `0` disables the cache |
| `-api-listen` | `:2112` | HTTP API and metrics address; empty disables both |
| `-api-token` | | Token for changing the blocklist and reading the query log over HTTP. Prefer `KAZE_API_TOKEN`: flags are visible to other users of the machine |
| `-query-log` | `10000` | Recent queries kept in memory for `/queries` and `/stats`; `0` keeps none |
| `-log-queries` | `false` | Also write every query to the log output, which systemd and Docker usually keep on disk |

Separate several values with commas:

```bash
sudo ./kazedns -upstreams 9.9.9.9,1.1.1.1 -block '*.tiktok.com' -allow s.youtube.com
```

`example.com` matches only that name. `*.example.com` matches it and all its subdomains. Allowed domains win over blocked ones.

A name is also blocked if it is an alias (CNAME) of a blocked one. If that breaks a site, allow either the site's name or the alias target; `alias_of` in `GET /queries` shows which target was blocked.

Blocklists can be hosts files, one domain per line (`*.` works here too), or adblock lists, of which only plain `||example.com^` rules are used. If a list fails to load, the previous version stays in use and the load is retried.

### Encrypted upstreams

By default queries go to the upstreams unencrypted, so your internet provider can read them. To encrypt them, use DNS over TLS or DNS over HTTPS:

```bash
sudo ./kazedns -upstreams tls://dns.quad9.net@9.9.9.9,tls://1.1.1.1
sudo ./kazedns -upstreams https://dns.quad9.net/dns-query@9.9.9.9
```

The address after `@` is where to connect, and the name before it must match the server's certificate. The address is required because looking the name up could need KazeDNS itself. Add a port to the name if it is not 853 or 443.

If the certificate is wrong or no encrypted upstream answers, the query fails; it is not sent unencrypted. The exception is a list that has unencrypted upstreams too: those are used when every encrypted one fails, with a warning at startup.

Checking certificates needs a roughly correct clock. A device without a battery-backed clock, such as many Raspberry Pis, should get its time from a server given by IP address, or it may be unable to resolve its time server after a power cut.

### Rules for particular devices

Put groups of devices in a JSON file and pass it with `-groups`:

```json
{
  "kids": {
    "clients": ["192.168.1.50", "192.168.2.0/24"],
    "block": ["*.tiktok.com"],
    "allow": ["school.example.com"],
    "blocklists": ["https://example.com/adult-sites.txt"]
  },
  "work laptop": {
    "clients": ["192.168.1.60"],
    "shared": false
  }
}
```

- A group's own rules come first, and its allowed domains win over its blocked ones. If they do not cover a name, the rules for everyone apply, unless `shared` is `false`.
- A device belongs to one group: the one with the most specific address range.
- Pausing affects only the rules for everyone; a group's own rules stay on.
- The HTTP API changes only the rules for everyone. The file is read at startup.

Devices are recognized by IP address, so give them fixed ones in your router. If your network uses IPv6, include those addresses too, or have the router announce only an IPv4 DNS server. If devices ask the router and the router asks KazeDNS, all queries seem to come from the router. A device can get around the rules by changing its address or using another DNS server.

### Local names

```bash
sudo ./kazedns -hosts nas.home=192.168.1.10,nas.home=fd00::10,printer.home=192.168.1.11
```

For more than a few, use `-hosts-file` with an address and its names on each line, like `/etc/hosts`. The file is read at startup.

Local names win over blocklists and are never forwarded; record types they do not have get an empty answer. Reverse lookups of their addresses return the first name given. Avoid names ending in `.local`, which most devices look up without asking a DNS server.

### Saved changes

The `-state` file is written on every change made over HTTP. Its directory must exist and be writable; in Docker, mount a directory rather than the single file. Saved changes win over `-block` and `-allow`, and the log says so at startup when they conflict. To start afresh, stop the server and delete the file. The server refuses to start with a damaged file rather than drop your changes.

## 🔧 HTTP API

| Request | Effect |
| --- | --- |
| `POST /add?inputURL=example.com` | Block a domain |
| `POST /remove?inputURL=example.com` | Unblock a domain, including one from a downloaded list |
| `POST /allow?inputURL=*.example.com` | Never block a domain |
| `POST /pause?duration=5m` | Turn blocking off for a while, at most `24h` |
| `POST /resume` | Turn blocking back on early |
| `GET /status` | Whether blocking is on, and when a pause ends |
| `GET /stats` | Top domains, top blocked domains and clients, over the queries in the log |
| `GET /queries` | The latest queries, newest first |
| `GET /list` | List the domains blocked for everyone |
| `GET /metrics` | Prometheus metrics |
| `GET /health` | Health check |

```bash
curl -X POST 'http://localhost:2112/add?inputURL=ads.example.com'
curl -X POST -H 'Authorization: Bearer change-me' 'http://192.168.1.2:2112/remove?inputURL=example.com'
```

Without a token, `POST` requests, `/stats` and `/queries` work only from the machine itself, using `localhost` or `127.0.0.1` in the URL. With a token, they always need it. The other `GET` requests are open to anyone who can reach the port. The API is not encrypted, so on a network you do not trust, use it through an SSH tunnel.

`/stats` and `/queries` accept `client=192.168.1.50`, `outcome=blocked` (or `local`, `cached`, `forwarded`, `failed`) and `limit=20`:

```bash
curl 'http://localhost:2112/stats?client=192.168.1.50'
```

The query log shows what everyone on your network looks up. It holds the last 10,000 queries, is never written to disk and is gone after a restart. `-query-log 0` turns it off.

Devices and browsers remember answers for a while: up to 10 seconds for a blocked name, and for an allowed one as long as its owner set, so a site opened during a pause can keep working after it. A restart ends a pause.

## 📊 Monitoring

Point Prometheus at port 2112, path `/metrics`. The counters are `dns_processed_ops_total`, `dns_blocked_total`, `dns_cache_hits_total`, `dns_cache_misses_total` and `dns_failures_total`.

## 🤝 Contributing

Contributions are welcome! Feel free to fork the repository, create a new branch for your feature or bug fix, and submit a pull request.
