# Operations

Everything that runs on the lab host lives in `lab/`; the dev machine only syncs and drives it.
`$LAB_HOST` / `$LAB_SUDO` come from the environment or `lab.local.env` (see `lab.env.example`).

## Sync sources to the build jail

```sh
./sync-src.sh            # rsync --delete of this repo (to /root/src) and ../nbtls (to /root/nbtls); refuses a clock skew
./sync-src.sh ptproxy    # only some trees: client catdb ptctl ptproxy ptlog lab nbtls nbtls-rs nbtls-quinn
```

Build outputs (`target/`, Go `bin/`) are neither sent nor deleted. Files are compared by content, and a
changed one gets its arrival time, so cargo never takes an edit for already built.

## CI

```sh
./ci.sh          # static checks (gofmt, go vet, rustfmt, clippy, zig fmt), then every offline test
./ci.sh lint     # only the static checks (each repo's lint.sh); ./ci.sh test: only the tests
```

Runs in the build jail on the working trees of this repo and `../nbtls`, uncommitted changes included, in its own
copy (`/root/ci`): a deploy from `/root/src` is not affected, and nothing is installed or restarted. Warnings are
errors. Every part runs even when one fails; the full logs are in the jail's `/var/log/portti-ci/`.

## Deploy

```sh
B=/usr/local/jails/containers/build/root/src
ssh $LAB_HOST $LAB_SUDO sh $B/lab/deploy-ptproxy.sh                     # build, install if changed, restart + wait
ssh $LAB_HOST $LAB_SUDO env PORTTI_TEST=1 sh $B/lab/deploy-ptproxy.sh     # cargo test first
ssh $LAB_HOST $LAB_SUDO env PTPROXY_FEATURES=mw-via,mw-no-trace sh $B/lab/deploy-ptproxy.sh  # with middlewares
ssh $LAB_HOST $LAB_SUDO sh $B/lab/deploy-ptctl.sh    # ptauth, ptctl, ptorg, ptorgweb, ptagent, ptrelay; tokens
```

Deploy ptproxy first when the policy schema grows.

How every install script works (`lab/lablib.sh`; `deploy-*.sh`, `install-client.sh`, `setup-logs.sh`): the scripts
run from the synced tree, never from copies. Tests run only with `PORTTI_TEST=1`. A binary or rc file is installed
only when its content changed (release builds are reproducible), and only then is the service restarted
(`PORTTI_RESTART=1` forces it). After a restart there is no fixed sleep: the script polls every 0.1 s until the pid
is alive, the process started after the binary was written, and the service's startup line is in its log. It fails
with the log tail as soon as the process and its daemon(8) supervisor are gone, or after 10 s.

## Bring-up order

On the host, as root (`ssh $LAB_HOST $LAB_SUDO sh $B/lab/<script>`), after `./sync-src.sh`:

1. Host and jails: `lab/host/setup-jails.sh`, `lab/host/setup-portti.sh` (install `lab/host/` into `~/bin` first),
   `lab/host/install-devfs-rules.sh`.
2. Gateway: `setup-firewall.sh`, `setup-transparent.sh`.
3. Control plane: `setup-ptorg.sh` → `setup-ctl-tunnel.sh` (wg1) → `deploy-ptctl.sh` (ptauth + ptctl + ptagent,
   tokens) → `setup-portal.sh` (ptgw hosts entries, corp DNS for `login.portti`, `services.json`) →
   `setup-wg.sh` (pf) → `deploy-ptproxy.sh`.
4. Logs: `setup-logs.sh`.
5. Private access and sites: `setup-pa-lab.sh`, `setup-org2-lab.sh`, `setup-site-lab.sh`.
6. Clients: `install-client.sh [--org-id ID] JAIL ...` (one call per org), `trust-portti-root.sh JAIL ...`.

## Try it

```sh
sudo jexec alice env HTTP_PROXY=http://10.1.0.1:3128 HTTPS_PROXY=http://10.1.0.1:3128 fetch -o - https://www.freebsd.org/
```

Operator UI: `ssh -L 8080:10.0.0.3:8080 $LAB_HOST`, open http://localhost:8080/, paste the admin token from
`ssh $LAB_HOST $LAB_SUDO cat /usr/local/jails/containers/ptcp/usr/local/etc/ptctl/admin.token`.

## Live tests

From the dev machine, against the running lab: `python3 tests/<name>.py` (they reach the host through
`tests/lab.py`, with `LAB_HOST` / `LAB_SUDO`).

- Each test restores what it changes (policy, pf state) in `finally`; SIGTERM and SIGHUP end a test like Ctrl-C,
  so the restore runs then too. Do not wrap tests in an external `timeout`: every wait inside is bounded.
- Tests that cause failed logins run under `LoginBudget` (`tests/lab.py`): they refuse to start if a login
  throttle is already blocked, and clear the throttles they added when they end. Tests can run back to back.
