# Architecture

portti is a small SASE gateway built from FreeBSD jails. A corp network (bridge1) has no route out except
through the gateway jail, where every connection is decided by policy, optionally TLS-inspected, and logged.

| part | where | what |
|---|---|---|
| ptproxy (Rust) | ptgw | data plane: explicit and transparent proxy, policy, TLS inspection (nbtls, KTLS), HTTP/2 and HTTP/3, middleware, DLP, URL categories — [ptproxy.md](ptproxy.md), [url-categories.md](url-categories.md) |
| ptagent, ptrelay (Go) | ptgw | pull policy and CA material from ptctl, compile pf anchors, WireGuard tunnels per org, UDP relays — [ptctl.md](ptctl.md) |
| ptctl (Go) | ptcp | operator plane: the policy frame, CA, tokens, operator API/UI — [ptctl.md](ptctl.md) |
| ptauth (Go) | ptcp | identity: users, login portal, token exchange — [identity.md](identity.md) |
| ptorg, ptorgweb (Go) | ptorg | org plane: each org's own contents and its console — [orgs.md](orgs.md), [org-plane.md](org-plane.md) |
| logpush, ptcollect, ptquery (Rust) | every node, ptlog, ptq | log shipping, storage and SQL — [log-platform.md](log-platform.md) |
| portti-netd, portti-agent, ptclient | clients, connectors | the endpoint client: device WireGuard key and tunnel, identity, enrollment — [identity.md](identity.md), [private-access.md](private-access.md) |
| catdb (Rust, C ABI) | linked into ptproxy, ptctl, ptorg | URL category database — [url-categories.md](url-categories.md) |

Diagrams of the flows (policy, packets, logs): [flow.md](flow.md). Jails and addresses: [lab-host.md](lab-host.md).

Every request a component makes on its own names it in `User-Agent`: `ptagent (portti)`, `ptctl (portti)`,
`ptorg (portti)`, `ptorgweb (portti)` (Go, `internal/httpx`), `ptproxy/<version> (portti)` (to ptauth and ptorg),
`logpush/<version> (portti)`, `portti-client/<version>`. What ptproxy relays for a client keeps the client's.
