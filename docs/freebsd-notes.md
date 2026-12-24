# FreeBSD notes

## KTLS RX fails between two KTLS endpoints on the same kernel (FreeBSD PR 296498)

- Symptom (15.1-RELEASE-p8, arm64): with KTLS on **both** ends of a connection inside this host
  (loopback, epair/bridge between jails), the receiver's first `recvmsg` returns `EBADMSG`;
  OpenSSL reports `ktls_read_n: decryption failed or bad record mac`. Reproduces with base
  `openssl s_server -ktls` + `openssl s_client -ktls` alone, any cipher (TLS 1.3 GCM/ChaCha20, TLS 1.2 GCM),
  with or without `ossl.ko`. KTLS on only one side (the other userland) works in every combination.
- Cause: SA-26:26.ktls fix 3444414cb463 ("ktls: Don't attempt to modify non-anonymous mbufs on the receive
  path") made RX refuse mbufs produced by `_mb_unmapped_to_ext()`, which drops the anonymous flag when KTLS TX
  mbufs cross an interface without unmapped-mbuf support (lo0, epair, vtnet here: no `MEXTPG`).
- Fix: commit 815976ee1412 "ktls: Propagate EPG_FLAG_ANON to mapped mbufs" (2026-07-29, MFC after 1 week).
  - https://bugs.freebsd.org/bugzilla/show_bug.cgi?id=296498
  - https://cgit.freebsd.org/src/commit/?id=815976ee14121bafe8a8ab002459d32f8928f2de
  - https://reviews.freebsd.org/D57557
- Not in releng/15.1 as of p8. Check: `grep EXT_FLAG_SFBUF_ANON /usr/include/sys/mbuf.h` (indirect: userland header).
- portti impact: none for real traffic (ptgw's peers are alice's userland TLS and internet origins). Affects only
  same-host KTLS↔KTLS, e.g. ptproxy's both-ends-KTLS unit test (`#[ignore]`d until the fix lands) or a
  KTLS-enabled server in another jail.
- How it was found: `truss` of `s_client -ktls` shows `setsockopt(TCP_RXTLS_ENABLE)=0`, then the first
  `recvmsg` → `ERR#89 'Bad message'`; then the one-side-KTLS matrix isolated it.

## FreeBSD KTLS cannot rekey: TLS 1.3 KeyUpdate ends KTLS sessions (nbtls K4)

- `ktls(4)` (15.1): session keys can be set only once per direction; applications must not rekey.
- TLS 1.3 peers may send KeyUpdate at any time and it must be accepted, so with KTLS (`ptproxy --ktls full`,
  nbtls `NBTLS_F_KTLS`) one KeyUpdate in either direction kills that connection: OpenSSL "no suitable record layer",
  or EBADMSG from the kernel for the next record. nbtls reports it as `NBTLS_ERROR` within milliseconds (no hang).
- TLS 1.2 renegotiation with KTLS: OpenSSL declines (no_renegotiation alert); a peer that insists closes.
- Without KTLS both work (verified: both KeyUpdate kinds, nbtls as server and client, poll and kqueue).
- Who sends KeyUpdate in practice: mostly stacks with per-key data limits (e.g. after very large transfers);
  common browsers/curl/OpenSSL do not on their own. Still a correctness hole for long/large KTLS connections.
- Evidence: nbtls `conformance/tests/assumptions.rs` A12, `boundary.rs` `k4_*`, `tls12_renegotiation_observe`.
- Related: OpenSSL issue on kTLS RX KeyUpdate (Linux) is still open: https://github.com/openssl/openssl/issues/31138
