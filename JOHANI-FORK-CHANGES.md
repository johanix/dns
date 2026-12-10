# johanix/dns — divergence from upstream miekg/dns

This is the `johanix/dns` fork of [`miekg/dns`](https://github.com/miekg/dns).
This document tracks every change the fork carries on top of upstream, so the
divergence stays legible as the fork grows.

**Upstream base:** miekg/dns **v1.1.72** (`cb21f4d2`, released 2026-01-22).
**Johanix baseline tag:** `v1.1.72-johanix.1`.

Branch model:

- `master` is a **pristine mirror of upstream miekg** — never branch off it for
  fork work and never open a PR into it.
- `main` is the fork's default / integration branch: `master` **plus** the
  johanix changes below. All fork work branches off `main` and merges back into
  `main`.

The authoritative list of divergences is `git log master..main`. Each entry
below corresponds to one logical change on that list.

---

## 1. Out-of-tree DNSSEC algorithm registry

- **Implemented:** 2026-05-13 (refined 2026-05-14 … 2026-05-15)
- **Commits:** `747cbcbc`, `a4e41a4b`, `3300006a`
- **Files / symbols:**
  - `algorithm.go` (new): `Algorithm` interface;
    `RegisterAlgorithm(num uint8, impl Algorithm) error`; sentinel errors
    `ErrAlgRegistered`, `ErrAlgBuiltin`; `builtinAlgorithms` guard set;
    `algRegistry` / `algRegistryMu`; `lookupAlgorithm`.
  - Registration also populates the existing public maps `AlgorithmToString`,
    `AlgorithmToHash`, and **`StringToAlgorithm`** (name → number), so callers
    that read those maps directly observe the new algorithm.
  - Dispatch wiring so a registered algorithm works everywhere the library
    accepts an algorithm number: `dnssec.go`, `dnssec_keygen.go`,
    `dnssec_keyscan.go`, `dnssec_privkey.go`, `sig0.go`.
  - Tests: `algorithm_test.go`.
- **Why:** let an application register a signature algorithm the library does
  not implement in-tree (notably post-quantum algorithms such as ML-DSA /
  FALCON / SQIsign / QR-UOV) at a **caller-supplied IANA codepoint**, without
  patching the library's built-in per-algorithm switches. The codepoint choice
  is the caller's; built-in numbers cannot be shadowed (`ErrAlgBuiltin`) and a
  number cannot be registered twice (`ErrAlgRegistered`).

## 2. DNSKEY scratch-buffer sizing for large PQ keys

- **Implemented:** 2026-06-08
- **Commits:** `5084720e` (merge `2a28f8f1`)
- **Files / symbols:**
  - `dnssec.go`: `(*DNSKEY).KeyTag()` and `(*DNSKEY).ToDS()` now size their
    key-packing scratch buffers to `max(DefaultMsgSize, keywire.packedLen())`;
    new helper `(*dnskeyWireFmt).packedLen()`.
  - Tests: `dnssec_largekey_test.go`.
- **Why:** `KeyTag()` and `ToDS()` packed the DNSKEY RDATA into a fixed
  `DefaultMsgSize` (4096-byte) buffer. A post-quantum public key larger than
  that (e.g. QR-UOV-I at ~23.6 KB) overflowed `packKeyWire`, so `KeyTag()`
  silently returned 0 and `ToDS()` returned nil; a zero KeyTag then trips the
  `rr.KeyTag != k.KeyTag()` guard in `RRSIG.Verify`, making high-level RRSIG
  verification impossible for large keys. `DefaultMsgSize` remains a floor, so
  allocation behavior is unchanged for all existing (sub-4 KB) keys.

## 3. RFC 2136 §2.5.2 delete-RRset `*ANY` unpack

- **Implemented:** 2026-07-09 (cherry-picked; original author date 2026-04-27)
- **Commits:** `c8cb509a` (tests), `79943c83` (`msg.go`)
- **Files / symbols:**
  - `msg.go`: `UnpackRRWithHeader` returns `&ANY{Hdr: h}` for any record with
    `Class == ClassANY && Rdlength == 0 && Rrtype != TypeANY`.
  - Tests: `update_delete_test.go` (delete-RRset / delete-RR pack + SIG(0)
    round-trip).
- **Why:** RFC 2136 §2.5.2 "delete RRset" placeholders carry `CLASS=ANY` with no
  rdata. Previously these were unpacked into a typed RR (e.g. `*DS`) with
  zero-valued scalar fields; most per-type `pack()` methods unconditionally
  serialize their fixed-size fields, so `unpack → pack` was not byte-identical
  and SIG(0) verification of inbound UPDATE messages failed with
  "dns: bad signature". Returning `*ANY` matches what the high-level
  `Msg.RemoveRRset` constructor produces and keeps the round-trip symmetric.

## 4. `oots` SVCB SvcParamKey (IANA SvcParamKey 12)

- **Implemented:** 2026-07-16
- **Files / symbols:**
  - `svcb.go`: constant `SVCB_OOTS SVCBKey = 12` (explicit jump to the IANA
    number; the preceding keys are iota-sequential and end at `SVCB_OHTTP` = 8);
    types `SVCBOots` (field `Oots []SVCBOotsEntry`) and `SVCBOotsEntry`
    (`Proto string`, `Weight uint8`) implementing `SVCBKeyValue`
    (`Key`/`pack`/`unpack`/`String`/`parse`/`copy`/`len`); recognized-protocol
    set `svcbOotsKnownProtos` (`do53`, `dot`, `doh`, `doq`); registry wiring in
    `svcbKeyToStringMap` (`SVCB_OOTS → "oots"`, reverse map derived) and
    `makeSVCBKeyValue`.
  - Tests: `svcb_test.go`.
- **Why:** implement the `"oots"` ("Opportunistic Operator-led Transport
  Signal") SvcParamKey from `draft-johani-dnsop-svcb-oots`. It advertises, per
  DNS transport protocol, the operator's confidence (as a percentage,
  0–100) that it can serve the nameserver's total query load over that
  transport. Codec semantics from the draft: wire entry is
  `[len L][L octets proto][weight]` concatenated (N ≥ 1); unrecognized protocols
  are ignored (never an error); a wire weight > 100 is clamped to 100 (never
  malformed); a duplicate protocol identifier makes the RR malformed and is
  rejected by both `unpack` and `parse`; presentation form is
  `oots="proto:weight[,proto:weight]*"` with insignificant order. The
  absence-default rules (`do53` → 100, others → 0) and "ignore in AliasMode" are
  consumer rules and are documented on `SVCBOots` but not enforced by the codec.
- **Superseded in part by §8:** the codec no longer drops unrecognized
  identifiers or clamps weights; both became consumer rules.

## 5. RSAMD5 key tag: no panic on a key shorter than three bytes

- **Implemented:** 2026-09-28
- **Commits:** `2e351da0` (released as `v1.1.72-johanix.3`)
- **Files / symbols:** `dnssec.go` `(*DNSKEY).KeyTag` (the RSAMD5 branch:
  `len(modulus) > 1` becomes `> 2`); test `TestRSAMD5KeyTagShortKey` in
  `dnssec_test.go`.
- **Why:** the RSAMD5 branch reads the tag from the last three bytes of the
  public key. With fewer than three bytes the slice started at -1, so
  `KeyTag`, and `ToDS` through it, panicked on such a DNSKEY. Any program that
  computes tags for DNSKEYs it did not create could be stopped by one record.
  Such a key now gets tag 0, as `KeyTag` returns for any key it cannot handle.
  Upstream removed the RSAMD5 branch altogether in v1.1.73 (#1724); this fork,
  on v1.1.72, keeps it for RFC 4034 B.1 and only guards the length.

## 6. Zone parser keeps the reason of a wrapped `ParseError`

- **Implemented:** 2026-10-20
- **Commits:** `61d38f8c` (released as `v1.1.72-johanix.4`)
- **Files / symbols:** `scan.go`: new `(*ZoneParser).setParseErrorFrom`, used
  in `(*ZoneParser).Next` wherever it rebuilt a `ParseError` from `err.err`
  alone (the rdata parse and the three `slurpRemainder` checks). Tests
  `TestPrivateParseError` in `privaterr_test.go` and
  `TestParseWrappedErrorKept` in `scan_test.go`.
- **Why:** since v1.1.58 (#1526), `PrivateRR.parse` and the IPSECKEY,
  AMTRELAY, APL and SVCB value parsers return a `ParseError` that holds its
  reason only in `wrappedErr`. `Next` rebuilt that error from the empty `err`
  string to add the file name, and dropped `wrappedErr`. So `NewRR` and zone
  files reported `dns: : "\n" at line: 1:N` with no reason, and
  `errors.Unwrap` returned nil; every `Parse` error of a private RR type was
  unreadable. `setParseErrorFrom` copies both fields: the message shows the
  reason, and `errors.Is` / `errors.As` reach it. Upstream master (v1.1.73)
  still has the bug; the same commit applies there unchanged.

## 7. `RawRequester`: the request as received, for SIG(0)

- **Implemented:** 2026-11-11
- **Commits:** `1740a09b` (to be released as `v1.1.72-johanix.5`)
- **Files / symbols:** `server.go`: new interface `RawRequester`
  (`RawRequest() []byte`); field `response.rawRequest`, set in
  `(*Server).serveDNS`; method `(*response).RawRequest`. Tests
  `TestRawRequestKeepsSignedRequestAsSent` and `TestRawRequestNilWithoutSIG`
  in `server_rawrequest_test.go`.
- **Why:** a SIG(0) signature (RFC 2931) covers the request as sent, and
  `(*SIG).Verify` needs those bytes. The server verifies TSIG itself over the
  bytes it read, but it hands a handler only the parsed `*Msg`, so a handler
  that verifies SIG(0) could only pack the message again. A re-pack differs
  whenever the sender compressed names differently: BIND's `nsupdate -k`
  compresses, so its SIG(0) never verified. `serveDNS` now keeps a copy of a
  request whose last additional record is a SIG (a copy, since a UDP buffer
  goes back to the pool before the handler runs), and the handler gets it
  from `w.(dns.RawRequester).RawRequest()`. Other requests are not copied and
  get nil. Key lookup and trust stay in the application; the algorithm
  registry (§1) applies as before, since the handler still calls
  `(*SIG).Verify`. Upstream has no equivalent.

## 8. `oots`: a lossless codec

- **Implemented:** 2026-11-14
- **Commits:** see PR (to be released as `v1.1.72-johanix.6`)
- **Files / symbols:** `svcb.go`: `SVCBOots` `unpack` / `parse` / `pack` /
  `String` and the type's doc comment; the recognized-protocol set
  `svcbOotsKnownProtos` is removed. Tests in `svcb_test.go`:
  `TestSVCBOotsLossless`, `TestSVCBOotsWeight150`, `TestSVCBOotsRRLossless`,
  `TestSVCBOotsOnlyUnknownInMessage`, `TestSVCBOotsPackRefusesMalformed`,
  `TestSVCBOotsOddIdentifierRoundTrip`, `TestSVCBOotsTrailingComma`,
  `TestSVCBOotsWeight150InZone`;
  `TestSVCBOotsWeightClamp` and `TestSVCBOotsUnknownSkipped` become
  `TestSVCBOotsWeightRaw` and `TestSVCBOotsUnknownKept`.
- **Why:** §4's codec dropped an identifier it did not know when it decoded,
  and clamped a weight above 100. A node that decodes and packs a record again
  (a secondary, a signer, a cache, an application injecting the record into a
  response) then served other bytes than it received, so the RRSIG over the
  original no longer matched. A record holding only unknown identifiers packed
  as an empty value, which every decoder refuses, failing the whole message.
  New identifiers could not be published while any such node remained. Now:
  - `unpack` and `parse` keep every entry, known identifier or not, in order;
    `unpack` and `pack` carry the weight octet as received. Which identifiers
    to act on, and reading a weight above 100 as 100, are the consumer's job.
  - Still refused: a duplicate identifier, a zero-length identifier, an entry
    overflowing the value, and an empty value on decode. `pack` refuses an
    empty value and a duplicate, so it never writes what decoders refuse.
  - `parse` accepts a decimal weight from 0 to 255, the whole octet, and
    refuses anything else. Whatever `String` writes, `parse` reads back: a
    secondary that receives a weight of 150 and writes its zone to a file can
    load it again. Limiting weights to 100 is the publisher's and the
    consumer's job, not the codec's.
  - `String` escapes an identifier byte outside printable ASCII as `\DDD` and
    a comma, colon or backslash twice, as alpn does (RFC 9460, Appendix A.1);
    `parse` reads those escapes. Identifiers of letters and digits read and
    print as before. A single trailing comma is still accepted.

---

## 9. SIG(0) on a response covers the query (RFC 2931 §3.1)

- **Implemented:** 2026-12-10
- **Files / symbols:** `sig0.go`: new `(*SIG).SignResponse(k, m, query)` and
  `(*SIG).VerifyResponse(k, buf, query)`; `Sign` and `Verify` become thin
  wrappers around the unexported `sign` / `verify`, which take an optional
  query and hash it between the SIG RDATA and the message. `Sign` and
  `Verify` are unchanged in behaviour. Tests in `sig0_response_test.go`.
- **Why:** RFC 2931 §3.1 defines two different signed data for SIG(0): on a
  request, "data = RDATA | request - SIG(0)"; on a response, "data = RDATA |
  full query | response - SIG(0)", where the full query is the entire query
  message that produced the response, as received. Upstream implements only
  the request form, so a response signed with it does not bind the response
  to the query and does not verify in an implementation that follows the RFC
  (and vice versa). draft-ietf-dnsop-delegation-mgmt-via-ddns-03 relies on the
  response form for mutual authentication between a child and the UPDATE
  Receiver. An empty query is refused (`ErrBuf`) so that a response is never
  signed or checked as a request by mistake. Upstream master (v1.1.73) has
  the same gap.

## Appending to this document

This is a living document. When the fork gains another change on top of
upstream, add a new numbered section here in the same format
(short name, implemented date from `git log --format=%ci`, commits, files /
symbols, why). Keep the entries in the order the changes landed, and leave the
upstream-base line at the top current if the fork is ever rebased onto a newer
upstream release.
