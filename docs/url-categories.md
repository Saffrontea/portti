# URL categories

Code: `catdb/`, `ptproxy/src/urlfilter.rs`.

Rules can match hosts by **category**. Categories are portti's fixed ids (`catdb/categories.json`, 45: adult, gambling,
games, social, finance, news, …, and `uncategorized`). Their contents come from the UT1 blacklists
(Université Toulouse Capitole, https://dsi.ut-capitole.fr/blacklists/, **CC BY-SA 4.0**); several UT1 lists can merge
into one id (`gambling` = gambling + arjel). Matching is by domain only (a host is in a category when a listed
domain is it or a parent of it), so the decision is also made at the CONNECT / SNI level.

- **Database = one trie per category** (crate `ptcatdb`, `catdb`). Each trie holds the host's labels in reverse
  order (`com` → `example` → `www`). A node may say *in* (this suffix and below) or *out* (an exception under an
  *in*), and the deepest one on the path decides.
  - Built minimal: entries an ancestor already decides are dropped, and equal subtrees are shared.
  - Read zero-copy from flat arrays (one allocation per file at most).
  - The builder streams the feed one line at a time. An arena is reserved from its lists' sizes (a key is never
    longer than its line). Nodes, edges and the edge stack get exact bounds from a dry first pass, in a
    fixed-capacity vector that panics rather than grows. Only the label table, whose size is unknown in advance,
    grows, and only when deduplicating leaves it more than 3/4 full. Tries are written straight to the file
    (sha256 computed while writing) and checked by reading them back mapped.
  - The category → trie direction comes first: a gateway holds **only the tries its policy names**, and a rule's
    state depends on those alone.
  - One crate for everything: ptproxy links it as a Rust dependency; ptctl calls it through its C ABI
    (`include/ptcatdb.h`, staticlib, cgo, package `internal/catdb/ptcatdb`). There is no second implementation in Go.
- **Heap or mmap** is decided per load, from a budget computed on the host itself (`catdb_budget`: physmem/16).
  - Heap if the tries fit twice (old and new are both held while one replaces the other), else mmap.
  - The choice is logged in `categories_loaded {version, storage, categories}`.
  - The worker's policy-dir capability has `CAP_MMAP_R`.
- **Policy** (per ruleset; Go `internal/policy/categories.go` ⇄ Rust `policy.rs`):
  ```json
  {"rules":[{"name":"no-gambling","action":"block","categories":["gambling"],
             "except":[{"hosts":["lotto.example"],"paths":["/results*"]}]},
            {"name":"warn-games","action":"warn","categories":["games"],"warn_ttl":3600}],
   "custom_categories":[{"id":"partner","name":"Partner"}],
   "recategorize":[{"hosts":["*.partner.example"],"categories":["partner"]}],
   "site_aliases":[["example.com","example.co.jp"]],
   "tls_inspection":{"bypass_categories":["finance"],"inspect_categories":[]}}
  ```
  - A rule matches by `hosts` **or** `categories` (at least one of the two). A host's categories come from
    `recategorize` (first match, replaces), else the tries, else `uncategorized`.
  - `site_aliases` make domains one site, merged into classes with union-find. A host under a member is also its
    name under every other member (`www.example.co.jp` is also `www.example.com`): the class's categories are the
    union, and `recategorize` / `except` written for one name apply to the same name elsewhere in the class.
    Top-level aliases apply to every org; an org's own are added for that org.
  - `except`: where one matches, the rule does not apply and evaluation goes on. An exception with `paths` decides
    per request: at CONNECT the rule is held back when inspected, and blocks when not inspected (nothing is seen).
  - `warn` (request rules only): a page (403) with a *Continue* form posted to `/.well-known/ptproxy/continue` on the
    same origin (explicit, transparent and inspected alike).
    - The form's MAC (random key per worker) covers org, who (user id, else client address), host, rule, lifetime
      and expiry. A continue from someone else, for another host, or late, does not verify.
    - A verified continue records an ack for `warn_ttl` seconds (60..604800, default 3600). Acks live in worker
      memory (at most 10k), so a restart forgets them.
    - Not inspected (TLS bypass, QUIC relay): no page can be shown, so the rule blocks (`warn: unshowable`).
  - TLS: host lists first (bypass, inspect), then categories (bypass, inspect), then default.
  - **Fail-closed**: a category the policy names whose trie is not here makes `block` rules naming it match every
    host (`message: category database unavailable`, event `categories_unavailable`). `allow`/`warn` do not match.
- **ptctl**:
  - `PUT /api/categories/feed` (a UT1 `blacklists.tar.gz`, admin) builds a version (content-hashed id) under
    `<data>/catdb/`; the current and the previous version are kept (older ones are removed).
  - `GET/PUT /api/categories/corrections` (admin): global fixes `[{host, categories}]`. A correction decides its
    host and everything below it, for every org, and is baked into the tries.
  - `GET /api/categories` (taxonomy, version, sizes), `GET /api/categories/lookup?host=` (org versions under
    `/api/orgs/{org}/categories…`). `/policy/test` answers `categories`, `inner`, `warn_ttl`, `unavailable`.
  - `GET /api/categories/{id}/entries?under=&after=&limit=` (admin): the category's explicit entries in key
    order (labels last first; `in` false = an exception), a page at a time (`next` → `after`), from a trie walk
    that seeks to `after`. `GET /api/categories/{id}/diff?…`: suffixes whose decision differs between the
    previous and the current version (only where it differs from the parent's change), at most 200k entries
    scanned per request (`next` set even with no changes). Also `ptcatdb list|diff` by hand.
  - The UI has a *URL categories* section (per category: entries, changes).
  - Agents: `GET /api/categories/db` (manifest, ETag) and `GET /api/categories/db/{version}/{file}`.
- **ptagent**: before writing a policy, it fetches the tries that policy names (sha256-checked) into
  `/usr/local/etc/ptproxy/catdb/<version>/` and writes `catdb/current.json`, which ptproxy watches. Old versions
  and unused tries are removed.
- **Records**: `proxy.categories` (ids), `proxy.catdb` (version), `proxy.warn` (shown | continued | accepted |
  rejected | unshowable); `decision: warn` for a page shown. ptquery counts warn as `enforced`.
- **CLI**: `ptcatdb build FEED OUT [CORRECTIONS.json]`, `ptcatdb lookup VERSION_DIR HOST [SPEC.json]`,
  `ptcatdb current VERSION_DIR ID…`.
- **Tests**: catdb 13 unit tests (random cross-check against a naive deepest-entry lookup, corrupt files,
  corrections, aliases, heap = mmap); `cargo test --release -- --ignored scale` measures a build of synthetic
  hosts (2M: 54 MB trie, 5 s, peak RSS 171 MB on the dev machine). ptproxy 67, Go policy / ptcatdb (cgo) / ptctl API /
  ptagent sync tests.
- **e2e** (build jail, no origin, hosts do not resolve): `sh e2e/urlfilter.sh PTPROXY PTCATDB`.
- **Order with ptagent** (no moment where a policy runs without its categories' tries):
  - Tries a policy adds are placed before the policy is written. ptproxy's policy watcher reloads the tries before
    swapping in the policy, and at start-up the tries are loaded before the first connection.
  - Tries a policy no longer names stay 15 s (`catGrace`) after it is written, and only then leave
    `current.json` and the disk.
  - Both are covered: e2e checks at start-up and on a swap, plus a ptagent unit test.
- **Not yet**: transparent mode in the e2e (it needs pf); explicit proxy traffic with credentials (explicit
  without them is of no org).
