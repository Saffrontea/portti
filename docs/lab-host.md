# Lab host: jails and networks

Built by `lab/host/setup-jails.sh` (idempotent; run as `ssh $LAB_HOST $LAB_SUDO sh ~/bin/setup-jails.sh`).

| item | value |
|---|---|
| layout | `/usr/local/jails/{media,templates/15.1-RELEASE,containers/<name>}` |
| template | base.txz + freebsd-update (15.1-RELEASE-p8) |
| jail type | thick (tar copy of template, ~500MB each) |
| network | VNET: `epair<id>b` in jail, `epair<id>a` on `bridge0` (10.0.0.1/24) |
| NAT | pf: `nat on vtnet0 from 10.0.0.0/24`, `pass all` (`/etc/pf.conf`) |
| DNS in jail | the host's upstream resolver, 8.8.8.8 (host uses local_unbound on 127.0.0.1) |
| config | `/etc/jail.conf` (common), `/etc/jail.conf.d/<name>.conf` (per jail) |
| rc.conf | `jail_enable`, `pf_enable`, `gateway_enable`, `cloned_interfaces=bridge0` |

```sh
sudo mkjail <name> <id>                                   # bridge0, 10.0.0.<id>
sudo mkjail <name> <id> <bridge>:<addr/prefix>[:<gw>] ... # multi-homed
sudo service jail start <name>
sudo jexec <name> /bin/sh
jls
```

k-th interface of jail `<id>` is `epair<id*10+k>` (`a` on host bridge, `b` in jail).
`play` predates this scheme and uses `epair10`.

## Networks

| net | where | notes |
|---|---|---|
| 10.0.0.0/24 | bridge0 | "internet side"; host 10.0.0.1, pf NAT to vtnet0 |
| 10.1.0.0/24 | bridge1 | "corp"; no host IP, no NAT — the only way out is ptgw |
| 10.4.0.0/24 | bridge2, bridge3 | the two orgs' data centers (same net on purpose, different FIBs); no host IP |
| 10.2.&lt;n&gt;.0/24 | wg `pt<n>` on ptgw | one WireGuard tunnel per org (devices, connectors, sites) |
| 10.3.0.0/24 | wg `wg1` | control-plane mesh between ptgw, ptcp and ptorg |
| 10.5.1.0/24 | lo1 in site1 | the networks behind a branch site |

## Jails

| jail | id | addresses | role |
|---|---|---|---|
| ptgw | 2 | 10.0.0.2, 10.1.0.1, 10.3.0.1, 10.2.&lt;n&gt;.1 | gateway: ptproxy, ptagent, ptrelay, pf (no IP forwarding) |
| ptcp | 3 | 10.0.0.3, 10.3.0.2 | control plane: ptctl, ptauth |
| ptlog | 6 | 10.0.0.6 | log collector (ptcollect, store `/var/db/ptlog/raw`) |
| ptq | 7 | 10.0.0.7 | log query (ptquery; the store nullfs read-only) |
| ptorg | 8 | 10.0.0.8, 10.3.0.3 | org plane: ptorg, ptorgweb (org console) |
| build | 20 | 10.0.0.20 | Rust/Go toolchain, builds only (sources in `/root/src`, `/root/nbtls`) |
| alice | 110 | 10.1.0.10 (corp), 10.2.0.3 (tunnel) | corp user of the first org |
| carol | 111 | 10.1.0.11 (corp), 10.2.1.3 (tunnel) | corp user of the second org |
| dc1 | 4 | 10.0.0.4, 10.4.0.1 (bridge2), 10.2.0.2 | first org's app connector |
| dc2 | 5 | 10.0.0.5, 10.4.0.1 (bridge3), 10.2.1.2 | second org's app connector |
| app1, app2 | 41, 42 | 10.4.0.10, 10.4.0.20 | private apps behind dc1 / dc2 (appsrv) |
| site1 | 9 | 10.0.0.9, 10.5.1.1 | a branch site's router |
| play | 10 | 10.0.0.10 | scratch |
