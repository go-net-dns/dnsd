# dnsd

An authoritative DNS server configured via HCL files.

[![Renovate](https://img.shields.io/badge/dependencies-Renovate-blue?logo=renovatebot)](https://github.com/renovatebot/renovate)

## Configuration

`dnsd` reads its configuration from the directory given by `--config-dir` (default: the current directory). [`etc/dnsd/dnsd.hcl`](etc/dnsd/dnsd.hcl) is a minimal example that passes `dnsd validate`. Relative paths inside the configuration, such as `authorized_keys_file`, start from the directory `dnsd` is run in.

The full documentation is at <https://go-net-dns.github.io/docs/dnsd/>.

These files are read from the configuration directory:

| Pattern | Purpose |
|---|---|
| `*.hcl` | Variable definitions, records, zones, server config |
| `*.vars.hcl` | Variable value overrides (higher priority than `default`) |
| `dyndns/*.hcl.b64` | Dynamic record payloads (base64-encoded HCL) loaded at startup |
| `acme-tokens/*.json` | Tokens of the [ACME API](#acme-dns-01-challenge-server), written by `dnsd` and loaded at startup |

Environment variables prefixed with `DNSD_` take the highest priority (e.g. `DNSD_PORT_OCI=9999`).

### gRPC dynamic updates

You can enable a dynamic submission listener in the `server` block:

```hcl
server {
	dns {
		bind {
			addr = "0.0.0.0"
			port = 53
			query {
				allow = ["192.0.2.0/24", "127.0.0.1", "2001:db8::/32", "::1"]
				deny  = ["192.0.2.254", "2001:db8::dead:beef"]
			}

			transfer {
				allow = ["198.51.100.10", "2001:db8:100::10"]
				deny  = ["198.51.100.254"]
			}
		}

		upstream {
			keepalive {
				interval_seconds = 5
				window_seconds   = 15
				timeout_seconds  = 2
			}

			group "google" {
				domains = ["example.com.", "lab.example.com."]
				weight = 10
				endpoint {
					addr    = "8.8.8.8"
					port    = 53
					percent = 100
				}
			}

			# Use system resolver nameservers from /etc/resolv.conf
			group "system" {
				weight = 20
				endpoint {
					addr            = "" # required, and empty with system_resolver
					system_resolver = true
					percent         = 100
				}
			}
		}
	}

	grpc {
		addr                 = "127.0.0.1"
		port                 = 50051
		net                  = "tcp"
		authorized_keys_file = "etc/dnsd/authorized_keys"
		allow                = ["127.0.0.1", "::1"]
		deny                 = []
	}

	metrics {
		addr = "127.0.0.1"
		port = 9090
		net  = "tcp"
		path = "/metrics"
		allow = ["127.0.0.1", "::1"]
		deny  = []
	}

	health {
		addr           = "127.0.0.1"
		port           = 8081
		net            = "tcp"
		readiness_path = "/readyz"
		liveness_path  = "/healthz"
		allow          = ["127.0.0.1", "::1"]
		deny           = []
	}
}
```

Dynamic payloads accepted by gRPC are persisted into `dyndns/*.hcl.b64` and immediately applied in memory. An accepted update is on disk before the reply is sent, and updates load at startup in the order they were accepted. If one does not load, `dnsd` does not start and the error names its file.
An update can only change the zones declared in the configuration files, or zones below them: any other zone is refused, and so is a record whose label is a full name (ending with a dot) outside them. **Before upgrading**, check the updates already stored: if one holds such a zone or record, `dnsd` does not start and the error names its file. Declare the zone in the configuration files, or remove that file. The same happens if you later remove a zone from the configuration files while stored updates still use it.
Names are compared without regard to the case of ASCII letters, and with their escapes read (RFC 1035, section 5.1): `\108ab.example.com.` is `lab.example.com.`. In HCL, write the backslash twice. **Before upgrading** from a version that compared names as written, check any name with an escape or a non-ASCII capital: two spellings of one name are now one name, and `É` is no longer the same as `é`.
A record's label only has to be unique within its own payload: two payloads can both hold `record "api"`, for two zones or to give one name several addresses. A zone can only list records of its own payload, and a zone of the configuration files only records of those files.
Authentication is done with an SSH signature over the raw HCL payload; the corresponding public key must be present in `authorized_keys_file`, unless the client presents an [SSH certificate](#openpubkeyoidc-style-certificate-auth).
An RSA key must sign with `rsa-sha2-256` or `rsa-sha2-512` (RFC 8332). `dnsd` refuses the older `ssh-rsa` algorithm, which uses SHA-1, in requests and in the signature of a certificate. **Before upgrading** from a version that accepted it, check that your clients use SHA-2: `dnsctl` does since `v0.0.4`. RSA keys and the `authorized_keys` file stay the same, but a certificate signed with `ssh-rsa` has to be issued again.
Keys should be stored in a separate `authorized_keys` file (not inline in HCL config).
`server.grpc` requires `allow` / `deny` (same ACL semantics as other listeners).

### Prometheus metrics

You can enable a dedicated Prometheus endpoint with `server.metrics`.

- `addr`, `port`: listener address for HTTP metrics
- `net`: must be `tcp`
- `path`: HTTP endpoint path (default `/metrics`)
- `allow` / `deny`: required client ACLs (CIDR or single IP, use `[]` when empty)

Exposed metrics include DNS question/response counters and dynamic gRPC submission counters.

### Health checks

`server.health` is required and exposes two HTTP endpoints:

- readiness (`readiness_path`, default `/readyz`): returns `200` when every upstream is available, `503` as soon as one is down
- liveness (`liveness_path`, default `/healthz`): returns `200` when process is alive

`allow` / `deny` are required on `server.health` (same ACL semantics as other listeners).

Each `bind` listens on both UDP and TCP and must define separate ACLs for standard queries and zone transfers.

- `query.allow` / `query.deny`: ACLs for regular DNS queries
- `transfer.allow` / `transfer.deny`: ACLs for AXFR and IXFR requests

Entries accept CIDR prefixes or single IPv4/IPv6 addresses. `allow` and `deny` must both be specified (use `[]` when empty). Evaluation order is always `deny` first, then `allow`. If `allow` is empty, clients are allowed unless explicitly denied. A rejected client receives `REFUSED`.

AXFR and IXFR are served over TCP, for zones that have an `SOA` record; without one, the answer is `SERVFAIL`. IXFR returns the current SOA alone when the client serial equals the current SOA serial. For any other serial, older or newer, it currently sends the full zone.

When `dnsd` also serves a zone below the transferred one, the transfer holds only the `NS` records at the top of that zone and the addresses of the name servers they point to. Transfer the zone below separately to get its records.

**Before upgrading** from a version that sent the records of the zones below as well: a secondary server that copies only the parent zone stops receiving them. Make it copy each zone it must answer for, then raise the serial of the parent zone. With an unchanged serial, a secondary server keeps its old copy.

### Answers

For a name in a served zone:

- **The name has the requested type**: the records, with the authoritative answer (`AA`) bit.
- **The name exists without that type**: an empty `NOERROR` answer, with `AA`. A name that only has names below it exists too.
- **The name does not exist**: `NXDOMAIN`, with `AA`.
- **The name is an alias (`CNAME`)**: the alias, then the records of its target when a served zone holds them. At most 8 aliases are followed.
- **The name is delegated to another server**: a referral without `AA`, holding the `NS` records and the addresses known for these servers.

Empty and `NXDOMAIN` answers carry the `SOA` record of the zone, which lets resolvers cache them (RFC 2308). Its TTL is the lower of the record's own TTL and its `minimum` field. Without `minimum`, that TTL is 0. A zone without an `SOA` record answers without one. In both cases these answers are not cached.

A record named `*` answers for the names that do not exist below its parent (RFC 4592). It never answers for a name that exists, even when that name lacks the requested type.

A query of type `ANY` gets an empty answer.

**Before upgrading** from a version that answered every missing name with an empty `NOERROR`, check two kinds of records:

- **`*` records**: they only matched the literal name `*`. They now answer for missing names.
- **`NS` records below the top of a zone**: `dnsd` used to answer with the records it held at or below such a name. It now sends a referral instead, which hides them, ACME challenges included. If this server is meant to answer for these names, remove the `NS` records, or declare the name as a zone of its own and move its records there.

### Upstreams

Upstreams are asked only for the IPv4 addresses of SRV targets that have no local `A` record. They are also probed, for the readiness endpoint and to skip the ones that do not respond. Client queries for other names are not forwarded to them.

`endpoint.system_resolver = true` expands to all nameservers from `/etc/resolv.conf`. `endpoint.addr` must still be written, as `addr = ""`.
You can optionally set `endpoint.port` to override the resolver port for all expanded nameservers.

`group.domains` is optional. When set, that upstream group is only considered for queried names inside those domains.

### ACME DNS-01 challenge server

`server.acme` enables an HTTP API that adds and removes `_acme-challenge` TXT records for DNS-01 certificate issuance, without writing them to the configuration files.

This API is specific to `dnsd`: an ACME client needs a hook or a plugin that sends the requests below. The Caddy module [`caddy-dns/acmedns`](https://github.com/caddy-dns/acmedns) speaks another protocol and does not work with `dnsd`.

Authentication uses **one token per DNS name**, created with [`dnsctl`](https://github.com/go-net-dns/dnsctl).

```hcl
acme {
  addr  = "127.0.0.1" # keep on loopback when the ACME client runs on the same host
  port  = 9053
  ttl   = 60          # optional TXT record TTL, default 60 s
  allow = ["127.0.0.1", "::1"]
  deny  = []
}
```

**Endpoints**

| Method | Path       | Description                          |
|--------|------------|--------------------------------------|
| POST   | `/present` | Store a challenge TXT value          |
| POST   | `/cleanup` | Remove a challenge TXT value         |
| GET    | `/healthz` | Liveness check                       |

All mutating endpoints require `Authorization: Bearer <token>`.

- Per-record tokens created with `dnsctl acme token create` are scoped to a single `_acme-challenge.<domain>.` FQDN.
- Wildcards are supported by `dnsctl`: `--fqdn '*.example.com.'` produces a token for `_acme-challenge.example.com.`.

**Request body** (`/present` and `/cleanup`):
```json
{ "fqdn": "_acme-challenge.example.com.", "value": "<challenge-token>" }
```

dnsd reads at most 16 KiB of the body: a JSON object that does not end within them is refused with status 400 and `invalid_json`. A client has 10 seconds to send its whole request, and the same limit applies to the health and metrics listeners.

**Per-record token workflow (recommended)**

```sh
# Create a token limited to _acme-challenge.example.com.
# (connection settings are read from config file / env vars / flags)
dnsctl acme token create --fqdn example.com.

# Wildcard cert token (maps to _acme-challenge.example.com.)
dnsctl acme token create --fqdn '*.example.com.'

# List tokens, or revoke the one held in a file
dnsctl acme token list
dnsctl acme token revoke --token-file ./acme-token
```

If `revoke` reports that the token's file could not be deleted, or that the deletion could not be synced to disk, the server refuses the token but may load it again when it restarts: correct the cause, then run `revoke` again.

**Calling the API**

Put the header `Authorization: Bearer <token>` in a file only you can read, here `acme-header`, so that the token does not appear on the command line:

```sh
# Add the challenge
curl --fail -H @acme-header \
  -d '{"fqdn": "_acme-challenge.example.com.", "value": "<challenge-token>"}' \
  http://127.0.0.1:9053/present

# Remove it once the certificate is issued
curl --fail -H @acme-header \
  -d '{"fqdn": "_acme-challenge.example.com.", "value": "<challenge-token>"}' \
  http://127.0.0.1:9053/cleanup
```

**Security notes**

- Keep the `token` value secret; treat it like a password.
- `dnsd` stores the tokens in `acme-tokens/`, inside its configuration directory. File names contain the tokens: keep that directory private, backups included.
- The API is plain HTTP. Bind `acme.addr` to `127.0.0.1` when the ACME client is on the same machine.
- TXT records added through this API are held in memory only: a restart loses them, and the client must add them again.
- Only `_acme-challenge.*` names inside a zone served by `dnsd` are accepted.
- While a challenge is present, its name exists, and so do the names above it: a `*` record above them no longer answers for them, nor for the missing names below them.

### OpenPubkey/OIDC-style certificate auth

In addition to raw SSH public keys (`authorized_keys_file`), `dnsd` also supports
SSH user certificate authentication for dynamic/ACME gRPC requests.

Current behavior:

- trust one or more user CAs via `trusted_user_ca_keys_file`
- validate submitted SSH user certificates against trusted CAs, and refuse those signed with `ssh-rsa` (SHA-1)
- extract email identities from certificate principals / key ID
- enforce allowlists via `authorized_emails_file` (exact email and domain rules)
- evaluate optional group expressions from certificate extensions (including OIDC/OpenPubkey-style group keys)

This provides practical OpenPubkey/OIDC-style authorization using SSH certificates.

## dnsctl client

[`dnsctl`](https://github.com/go-net-dns/dnsctl) is a separate project. Its
[releases](https://github.com/go-net-dns/dnsctl/releases) provide binaries.

## Usage

With Go alone:

```sh
# Build the binary
go build -o bin/dnsd .

# Validate the example configuration
bin/dnsd validate --config-dir etc/dnsd

# Run the server
bin/dnsd run --config-dir etc/dnsd
```

`task build`, `task validate` and `task run` do the same through [pkgx](https://pkgx.sh/).

Dynamic updates, with `dnsctl`:

```sh
# Submit a payload, signed through ssh-agent
dnsctl dyndns submit --file ./update.hcl

# Submit a payload, signed with a given key
dnsctl dyndns submit --file ./update.hcl --ssh-key ~/.ssh/id_ed25519
```

## Dependencies

Managed by [Renovate](https://github.com/apps/renovate). Covers:
- Go modules (`go.mod`)
- GitHub Actions
- `pkgx.yaml` (`go.dev`, `taskfile.dev`)
