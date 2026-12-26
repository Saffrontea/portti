# portti

A small SASE lab on FreeBSD jails: a gateway that sees every connection from a corp network, decides it by
policy (per user, group, org, URL category), TLS-inspects it when told to, and logs it — plus the control
plane, multi-tenant orgs, identity, WireGuard devices, private access to apps behind connectors, and a log
platform with SQL.

- **ptproxy** (Rust): explicit and transparent proxy, TLS inspection over [nbtls](https://github.com/Saffrontea/nbtls) with FreeBSD KTLS,
  HTTP/2 and HTTP/3, middleware, DLP, URL categories, Capsicum privilege separation.
- **ptctl / ptagent / ptauth / ptorg** (Go, stdlib only): policy, CA, tokens, pf anchors and WireGuard per org,
  identity and login portal, org consoles.
- **ptlog** (Rust): logpush on every node → ptcollect → ptquery (SQL).
- **client** (Rust core + Go CLI): device key and tunnel, identity, enrollment.

See [docs/architecture.md](docs/architecture.md) for how the parts fit together.

## Layout

| path | what |
|---|---|
| `ptproxy/`, `ptctl/`, `ptlog/`, `catdb/`, `client/` | source |
| `lab/` | what runs on the lab host: deploy and setup scripts, `lab/jails/` (rc scripts and config per jail), `lab/host/` (host bootstrap: `mkjail`, jails, devfs) |
| `tests/` | live tests, run from the dev machine against the lab |
| `docs/` | how it works |
| `notes/` | TODO, verification and measurement records |
| `ci.sh`, `lint.sh` | static checks and tests in the lab's build jail; the static checks alone, anywhere |
| `sync-src.sh`, `dev-env.sh` | dev side: sync sources to the lab's build jail |

## Requirements

- One FreeBSD 15.1 host (arm64 tested) for the jails, reachable over ssh; root there via sudo.
- [nbtls](https://github.com/Saffrontea/nbtls) checked out next to this repository (`../nbtls`).
- In the build jail: Rust, Go, Zig (for nbtls), OpenSSL ≥ 3.5 (QUIC).

## Quick start

```sh
cp lab.env.example lab.local.env     # LAB_HOST (ssh destination), LAB_SUDO (default sudo); untracked
./sync-src.sh                        # sources → the build jail
ssh $LAB_HOST $LAB_SUDO sh /usr/local/jails/containers/build/root/src/lab/deploy-ptproxy.sh
```

Bringing a lab up from nothing, deploying, and the operator UI: [docs/operations.md](docs/operations.md).

## Docs

| | |
|---|---|
| [architecture](docs/architecture.md), [flow](docs/flow.md) | parts, and diagrams of policy, packet and log flows |
| [lab-host](docs/lab-host.md) | jails, networks, addresses |
| [operations](docs/operations.md) | sync, deploy, bring-up order, UI |
| [ptproxy](docs/ptproxy.md) | policy, inspection, h2/KTLS, Capsicum, transparent mode, middleware, DLP |
| [ptctl](docs/ptctl.md) | ptctl and ptagent, L3/L4 firewall, CA |
| [url-categories](docs/url-categories.md) | category database and policy axis |
| [orgs](docs/orgs.md), [org-plane](docs/org-plane.md) | tenants, groups, per-org FIB, the org plane |
| [identity](docs/identity.md) | ptauth, login portal, WireGuard devices, ptclient |
| [private-access](docs/private-access.md) | connectors, direct P2P and relays |
| [log-platform](docs/log-platform.md) | logpush, ptcollect, ptquery |
| [freebsd-notes](docs/freebsd-notes.md) | KTLS issues found on the way |
