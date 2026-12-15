%%%
title = "pqscan — A Fast, Chainable Cipher-Configuration Scanner for TLS, QUIC, and Post-Quantum Readiness"
abbrev = "pqscan"
ipr = "none"
docName = "pqscan-spec-00"
category = "info"
area = "Security"
workgroup = "Independent Submission"
keyword = ["TLS", "QUIC", "post-quantum", "cipher classification", "network scanning"]
date = 2026-11-05
submissionType = "independent"
language = "en"

[seriesInfo]
name = "Internet-Draft"
value = "pqscan-spec-00"
stream = "independent"
status = "informational"

[[author]]
initials = "S."
surname = "Singh"
fullname = "Shaineel Singh"
organization = "pqscan project"
  [author.address]
  email = "shain.singh@owasp.org"
%%%

{mainmatter}

# pqscan — Product Requirements Document

## Spec card

| | |
|---|---|
| **Name** | `pqscan` |
| **One-liner** | A small binary reads TLS and QUIC cipher configuration and the post-quantum readiness on every target; stdin → stdout, one JSON record per line, chainable. |
| **Modelled on** | Capability breadth of cryptonice / gnutls-cli-debug; UX and chainability of httpx / nuclei / naabu. |
| **Runtime shape** | One static binary, no runtime deps, cross-compiled for linux/macos (amd64, arm64), Windows best-effort. |
| **Primary modes** | `fast` (single handshake per target), `deep` (gnutls-cli-debug-style exhaustive probing), `pq` (PQ-focused forced-group probing), `selftest` (planned). |
| **Scale ambition** | Comfortable on a single domain; honest to a /24; viable for one box scanning a whole IPv4 /8; whole-internet fast-pass is supported as a documented multi-box recipe with shards. |

---

## 1. Problem statement

The 2024–2026 NIST PQC standardisation wave (FIPS 203 ML-KEM, FIPS 204
ML-DSA, FIPS 205 SLH-DSA; HQC joined in 2025) moved post-quantum readiness
from the research papers into live TLS deployments. Browsers already
negotiate `X25519MLKEM768` by default. RFC 10024 registers the ECDHE-MLKEM
hybrid groups. ML-DSA and the composite ML-DSA schemes, with PQ
certificates, enter the registries and the CAs. The transition runs in the
cipher configuration layer. Security teams audit that layer least; the
tooling covers it worst.

The current tools take three shapes. None fills the gap:

- **Exhaustive** (gnutls-cli-debug, testssl.sh, TLS-Scanner): the deepest
  probe set; interactive; one target at a time; slow; and little or
  awkward PQC-group support.
- **Fast/scalable** (zgrab2, masscan + follow-up): the scale; thin
  per-target TLS insight; no PQ classification.
- **Accessible** (cryptonice, sslscan): friendly output; Python/Perl-based;
  serial, one target at a time; not chainable; pre-PQC.

No modern, fast, small, dependency-free tool carries the whole set:

- exhaustive cipher-configuration reads, of the gnutls-cli-debug class;
- PQC readiness rates on a stated rubric;
- natural pipes into the subfinder → httpx → nuclei ecosystem;
- scale from one domain to a /16, with no change of model.

`pqscan` is that tool.

## 2. Goals and non-goals

### Goals

- **G1 — Full TLS cipher-config enumeration (server side).** All protocol versions offered/probed (SSLv3 optional; TLS 1.0–1.3 core), all cipher suites testable suite-by-suite, key-exchange groups, signature algorithms, cert chain analytics — the gnutls-cli-debug probe set, re-thought for automation.
- **G2 — PQC classification as a first-class output.** Every negotiated or observed parameter is scored `pq | pq_hybrid | classic | obsolete`; a per-host readiness rating with reasons; harvest-now-decrypt-later (HNDL) risk flag.
- **G3 — Full-protocol coverage: TCP TLS + QUIC.** TLS over TCP for HTTP/1.1 and h2 (ALPN-driven), and TLS 1.3 over QUIC (h3) on UDP/443, including PQ group negotiation inside QUIC.
- **G4 — Chainable like the import toolset.** Plain hosts, `ip:port`, URLs in on stdin; `-json/-jsonl/-csv` out on stdout; deterministic exit codes; pipe-in/pipe-out all the way.
- **G5 — Fast past any TLS tool today.** Multi-gigahertz handshake engine: ≥ 2,500 handshakes/s/core in fast mode; 100k+ in-flight connections; p95 per-target completion < 15 s in fast mode under load.
- **G6 — Small.** Single static binary ≤ 15 MB, no configuration required; `pqscan -u example.com` is a complete invocation.
- **G7 — Reverse-DNS-aware discovery.** Given IP ranges, enrich with PTR records and pick SNI candidates automatically, with multiple deduplicated SNI strategies.

### Non-goals (v1)

- Not a vulnerability scanner with exploit logic (heartbleed/ROBOT/CCS-injection classes ship as a *separate opt-in legacy module*, reusing classic public probe logic — they are not the reason the tool exists).
- No fuzzing, no downgrade/CVE classification reports in the style of security-metric dashboards; ratings are configuration facts, not CVE claims.
- No browser-grade TLS stack mimicry beyond client-hello fingerprint presets (uTLS presets are in; JS-emulating fingerprints are out).
- No DTLS, SSH, SMB, VPN (IKEv2) cipher analysis in v1 (v2 candidates).
- No centralised intelligence: pqscan is the *point tool* in a pipeline, not a database.

## 3. Related work — the plain survey

| Tool | What it does well | Why the repo does not adopt it |
|---|---|---|
| **cryptonice** (F5 Labs) | Broad scan menu (TLS, HTTP, HTTP2, DNS, JARM), readable JSON report, sslyze-backed rigor | Python + async per-target model; not built for 10k/s fan-out; PQC groups/certs absent; not pipe-first |
| **gnutls-cli-debug** | The reference-standard exhaustive per-protocol/per-suite probing of a single server | One target at a time; interactive; no scripting of probe matrix; no PQC groups |
| **testssl.sh** | Very complete suites + legacy protocols + vulnerability checks; portable bash | Shell; slow per target; PQC groups treated as opaque hex; output not pipeline-native |
| **sslyze** | Solid python TLS probing library, per-version suite enumeration | Python, serial; PQC gaps same as cryptonice |
| **zgrab2** | The scale leader: Go, modular scanners, banner grab, JSON, pipes into masscan/zmap | TLS probe depth is shallow by design (one/​few handshakes); no PQ classification; probe matrix not user-extensible |
| **masscan / zmap** | SYN-port discovery at extreme rates | Not a TLS client; out of scope — they should feed pqscan (`masscan \| pqscan`) |
| **TLS-Scanner** (TUD) | Research-grade exhaustive protocol analysis | Academic codebase, not packaging/UX for ops use |
| **httpx / nuclei / naabu** | The chainability and output dialect, resume, stats, rate flags | Not TLS-deep (httpx does one handshake); nuclei's TLS data is template-shaped; naabu is only ports |
| **Censys / Shodan** | Mass passive TLS datasets incl. PQ group observations | Remote-only datasets; no active per-suite probing; no on-demand targeting |

**Synthesis rule.** Port discovery stays with naabu/masscan/zmap (compose, never rebuild); host discovery stays with subfinder; HTTP content work stays with httpx; nuclei keeps its template engine. pqscan covers exactly one altitude: the *cipher-configuration plane* (TLS 1.x + QUIC handshake parameters, certificates, PQC classification) at speeds compatible with them.

## 4. Language decision: Go or Rust

Both are viable for a scanner of this shape. The decision matrix below is written so it can be re-scored when facts change (Section 10).

### 4.1 Go

**Advantages**

- crypto/tls ships ML-KEM by default (Go 1.24: `X25519MLKEM768` enabled by default; 1.25 exposes it in `ConnectionState.CurveID`; 1.26 adds `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`) — the *negotiated* hybrid group is observable without any C bindings.
- TLS 1.0–1.2 client with explicit suite lists: per-suite "offer-one, observe-accept" probing is ~20 lines per probe natively.
- uTLS (`refraction-networking/utls`) gives ClientHello-level control — custom `supported_groups` lists, hand-set `key_share`, browser presets — the probe mechanism for the non-stdlib and obsolete groups (`X25519Kyber768Draft00`, HQC/BIKE experimentals) that stock stacks refuse to construct.
- quic-go wraps crypto/tls, so the same group control carries to QUIC/h3.
- The import toolset's ecosystem is Go: the output conventions (streaming JSONL, `-stats`, `-resume`, shard semantics of the zgrab2 shape) carry over as-is. The cross-compilation and the goreleaser release are one command.
- The contributor pool, the iteration speed, and the MIT licensing signal (MIT + explicit vendoring policy) fit this project.

**Costs and risks**

- GC pauses and per-connection memory overhead vs Rust at the same in-flight count (mitigated in Section 7's budgets; not decisive at this scale: handshakes are RTT-bound, not CPU-bound).
- crypto/tls's API boundary: some 1.2-era suites and all non-stdlib groups stay invisible to stock stacks — uTLS handles them; SSLv2/SSLv3 are absent from Go entirely (optional -legacy sidecar, Section 8.4).
- One version constraint to encode in CI: setting `Config.CurvePreferences` *replaces* defaults (a list without 4588 silently kills PQ), and `go < 1.24` tool lines revert PQ defaults. The CI matrix pins toolchain lines and asserts the engine defaults, so the probe truth stays version-independent.

### 4.2 Rust

**Advantages**

- rustls ≥ 0.23.22 has ML-KEM in core (`prefer-post-quantum` feature) plus the `rustls-post-quantum` crate (ML-DSA variants, aws-lc-rs provider); the provider API is the cleanest route in *any* stack to inject custom KEM groups — a real advantage where the requirements later include first-class HQC/BIKE probing.
- No GC; deterministic tail latency; typically 2–3× smaller steady-state memory per connection; `io_uring`-based networking stacks exist for extreme-scale work.
- Single-binary sizes ~5–8 MB, as delivered.

**Costs and risks**

- TLS 1.0/1.2 legacy-suite enumeration in rustls is deliberately restricted; SSLv3-era probing needs vendored OpenSSL bindings (bloat, unsafe surface) — the same sidecar problem as Go, with worse ergonomics.
- QUIC coverage via quinn (rustls) exists, but crypto/tls-driven quic-go inherits Go's PQ defaults today; quinn's PQ surface tracks rustls' (fine, but a moving target to pin in CI).
- Async (tokio) adds a second ecosystem to reason about in code review; per-probe cancellation (deep-mode thousands of short-lived handshakes) is where Rust async bugs breed.
- Slower iteration; smaller contributor pool for a CLI tool whose main distribution channel is `go install`/Homebrew.

### 4.3 Decision

**Go, with uTLS for the Hello construction, and quic-go for the UDP plane.** The binding constraint for a cipher scanner is *socket-parallelism and latency*, not per-connection CPU (Section 7's math), so Rust's throughput edge is mostly theoretical here; Go's ecosystem (the import toolset's conventions, goreleaser, crypto/tls MLKEM defaults, uTLS) buys that shape the PRD treats as a requirement. The Rust choice returns only when real measurements show Go missing its throughput SLOs with no fix in reach. The choice is recorded with its kill-switch criteria (ADR-0001: the switch is a decision, not a taste).

## 5. Feature set

### 5.1 Targeting and discovery

| Capability | Detail |
|---|---|
| Single target flags | `-u host`, `-u host:port`, `-u https://host`, `-cidr 192.0.2.0/24`, `ip:port` in one input grammar |
| List + stdin | `-l file`, stdin pipe (auto-detected), both mixed; dedupe (exact + recent-LRU) |
| Ports | `-p 443` default; comma list, ranges (`8000-8100`); per-port handshake plan |
| SNI strategies | `auto` (default): use SNI when hostname present; SNI-less IP probe otherwise; `ptr-then-ip`; `ip-only`; `strict-sni` (planned: non-matching certs fail a readiness rating; the records stay) |
| Reverse DNS | `-ptr` workers resolve PTR per IP (the bounded pool over the system resolver: 4 workers, a 2 s budget, a 1024-entry LRU of positives; the EWMA timeouts and the negative cache stay planned) and promote the PTR hostname to SNI candidate; PTR is enrichment, never a blocker (never head-of-line blocking — Section 7.6) |
| Sharding / resume | `-shard i/n` like zgrab2; `-resume` from WAL; `-stats` live rate/error view |

### 5.2 Modes

- **`fast` (default):** one engineered handshake per (host, port): the
  current browser-grade hello (the crypto/tls default set, PQ-hybrid
  key share preferred; uTLS presets stay planned). The read: the
  negotiated parameters, the cert chain, ALPN
  (h2 presence), the features. The optional one-shot HTTP probe: `-http`
  (off by default for raw IP sweeps; on for domain workflows).
- **`deep`:** computes a per-target probe *plan* and executes it
  (Section 7.4). The set: version-by-version and suite-by-suite
  "offer-one / observe-accept" enumeration, group enumeration (the
  native set + the share-less raw first-flight offer's non-stdlib and
  obsolete groups), signature-algorithm
  negotiation, HRR detection, resumption/ticket checks, 0-RTT
  acceptance, insecure-renegotiation and fallback-SCSV checks.
  Full-matrix opt-in (`-deep full`). The default deep plan caps probes
  per target (24) with a time budget.
- **`pq`:** forced-group probing — send a hello carrying *only*
  PQ-capable groups (`X25519MLKEM768`, `SecP256r1MLKEM768`,
  `SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM512`-era drafts, obsolete
  Kyber drafts as a compat oracle); observe which the server accepts;
  offer the PQ sig schemes (`mldsa44/65/87`, composite ML-DSA);
  classify certs; give the readiness rating. The offer set's per-probe
  observations record into the record's deep block (`mode: "pq"`, the
  deep executor's shape: `attempted/ok/rejected` + findings
  `probe/result/detail`); `-mode pq -jsonl` carries the offer set
  exactly as `-mode deep` carries the deep matrix, and the `-text`
  line carries the same counts tail as `deep=pq:<N>p/<N>ok/<N>rej`
  ([§5.7 — Output and chainability](#57-output-and-chainability)). The mode runs across the whole target set on a schedule.
- **`selftest` (planned):** runs the tool's own handshake engines against an
  embedded instrumented endpoint. The read: the local machine's
  TLS-stack capability matrix (what a fleet *can* reach, not only what
  servers offer). `serve` mode (the instrumented endpoint as a
  long-running service) stays outside the v1 surface.

### 5.3 Protocol coverage matrix

| Plane | Coverage in v1 |
|---|---|
| TLS over TCP | TLS 1.0, 1.1, 1.2, 1.3 full first-class; SSLv3 via legacy module (opt-in); SSLv2 out of scope until demand (record as TODO) |
| HTTP/1.1 over TLS | ALPN `http/1.1` + optional single GET probe (`-http`): status, server header, HSTS, Alt-Svc (h3 hint) |
| HTTP/2 over TLS | ALPN `h2` observation; optional negotiated-protocol HTTP probe |
| HTTP/3 / QUIC | TLS 1.3 inside QUIC v1 (RFC 9000) / v2 (RFC 9369) on UDP/443; PQ group negotiation observed via `ConnectionState` from quic-go; h3 verified by direct QUIC handshake (Alt-Svc used as a hint only — direct probe is truth); the deep census completes one HTTP/3 GET, so "ALPN h3" and "h3 serves requests" read as separate rows |
| QUIC modes | `fast-quic` single handshake; `deep-quic` group enumeration limited to stdlib-supported groups (v1), plus the RFC 9369 transport-version rung (the v2 offer; the negotiated version named in the finding) and the functional HTTP/3 rung (the SETTINGS frame, then one GET through the pinned quic-go h3 stack); exotic-group construction inside QUIC deferred to v2 (forked TLS stack required) |

### 5.4 Handshake-engine capability checklist (client plane)

- Versions: force exact min/max; send-only-this-version probes (1.2-era).
- Suites: offer exact suite lists (single or sets) on 1.0–1.2; 1.3 suites fixed set, reported per-acceptance.
- Groups: `CurvePreferences` (stdlib groups incl. 4587/4588/4589) via
  crypto/tls; the share-less raw first-flight offer carries the
  non-stdlib groups (the obsolete Kyber drafts; the HRR answer names
  the server's demanded group, and the HRR random itself is the
  observation). uTLS raw-extension mode stays a planned mechanism.
- Sig algs: force `signature_algorithms` and `signature_algorithms_cert` lists (incl. PQ schemes).
- Features observed/verified: ALPN (http/1.1, h2, h3), extended master secret, session tickets, resumption via PSK (and resumption *rate* over N connections, cryptonice-parity), 0-RTT attempt + acceptance, fallback SCSV, renegotiation behaviour, compression check.
- Fingerprints: JA3/JA4 *of the tool's own hello* (the transparency: what the tool sent), JARM of the server (optional flag), uTLS presets: Chrome/Firefox/Safari/iOS/Gotls (planned).

### 5.5 Certificate analytics

- Full chain parse: subject/issuer, SANs, validity, key algorithm and size (RSA/ECDSA curve/Ed25519/Ed448), signature algorithm of every cert in chain, key-usage, SCT/CT presence.
- **PQC cert classes** via OIDs: ML-DSA-44/65/87 (RFC 9881 OIDs `2.16.840.1.101.3.4.3.17–19`), SLH-DSA, composite/hybrid cert drafts (composite ML-DSA cert types), plus ECDSA/RSA/other classification.
- Cross-observation: negotiated sig scheme vs cert sig alg (mismatches surfaced), issuer hierarchy PQ-readiness (whether the CA is itself PQ or classic — it sets the wait before the leaf's PQ renewal).

### 5.6 PQC classification and scoring

Classification tables live in generated code (the `internal/classify` regen tables), snapshot-sourced from IANA; drift re-generates, a hand edit never happens.

- **KEX classes (the shipped `internal/classify` taxonomy):** `pq_hybrid`
  (4585–4589), `pq_hybrid_draft` (25497/25498 — the obsolete Kyber drafts,
  the compatibility oracle), `hybrid_sm` (4590 — the SM-family hybrids),
  `pq_pure` (MLKEM512/768/1024 pure groups), `classic` (X25519, P-256/P-384,
  FFDHE), `obsolete` (the RSA-kex family, the RC4 era, non-compliant
  classes).
- **Auth/sig classes:** same taxonomy over `mldsa44/65/87` (0x0904–0x0906), SLH-DSA schemes, composite ML-DSA schemes, dual-cert `dual_signature_algorithms` extension detection, classic RSA/ECDSA/EdDSA.
- **Readiness rating (the rubric, weights fixed in code + printable):** the
  shipped rule table is `internal/classify/rubric.go` `DefaultRubric` —
  seven rules, table order:

| Rule (the code name) | Points | Fires when |
|---|---|---|
| `negotiated_pq_hybrid` | 40 | the negotiated class reads `pq_hybrid` |
| `negotiated_pq` | 30 | the negotiated class reads `pq` |
| `cert_pq_sig` | 25 | the certificate analysis reports a PQ signature (it stays 0 until that analysis feeds it) |
| `obsolete_draft_negotiated` | −15 | an obsolete-draft group negotiates (the HNDL signal) |
| `no_pq_offer` | 0 | nothing PQ-capable was offered (informational: no points, never fatal) |
| `weak_classical_preferred` | −5 | a classical group is accepted over an offered `pq_hybrid` |
| `dual_cert` | 20 | a dual certificate is observed (it stays 0 until that analysis feeds it) |

The rating bands (the readiness rubric, clamped 0–100): `pq-ready` ≥ 80,
`pq-ready-hybrid` ≥ 60, `pq-partial` ≥ 40, `pq-missing` 1–39; a
scan-error surfaces as 0 (`error` set; a zero-signal scan is an error
state, not a grade). The shipped verdict block is the schema's `pq`
object: `score`, `label`, `hndl`, `summary`. The `hndl` boolean is the
scanner's harvest-now-decrypt-later warning: it sets on any server that
accepts an obsolete-draft PQ group — the classical half of such a hybrid
stays decryptable to a future CRQC, and the flag is the warning, not a
proven session break. The planned boolean set — `kex_pq`,
`auth_pq_signal`, `cert_pq` — stays a design item (planned); no build
records them yet.

### 5.7 Output and chainability

**Dialect rules (non-negotiable):** stdin→stdout all the way; one JSON object per line in `-jsonl`/`-json`; human text default is single-line-per-target like httpx; `-csv` for spreadsheets; exit codes documented; a `--silent` that means *only results*.

- Grammar in: hostname, `host:port`, `ip`, `ip:port`, `scheme://host[:port]`, CIDR notation, and the explicit parsers `-from-httpx` (httpx text mode lines), `-from-naabu` (`host:port`), `-from-nuclei` (the pinned nuclei `-j` findings). A masscan stdin auto-parse stays planned design (no masscan parser ships today). Raw pipes "just work" without a flag (first recipe below is two plain pipes).
- JSONL record (versioned `schema: 1`), full example (captured live on
  google.com; the machine-readable published schema lives at
  `docs/schema-v1.json`, generated from the goldens
  and drift-checked in CI):

```json
{"schema":1,"mode":"fast","target":{"input":"google.com","host":"google.com","ip":"","port":443,"ptr":"","sni_used":""},"handshake":{"negotiated":4588,"group_name":"X25519MLKEM768","group_class":"pq_hybrid","suite":"TLS_AES_128_GCM_SHA256","version":"tls-1.3","alpn_neg":"h2"},"quic":{"attempted":true,"state":"negotiated","negotiated":4588,"group_name":"X25519MLKEM768","group_class":"pq_hybrid","discovered":{"alt_svc_h3":true,"h3_direct":true}},"cert":{"sig_alg":"ecdsa-with-SHA256","sig_pq":false,"key_alg":"ECDSA","key_pq":false,"dual":false},"pq":{"score":40,"label":"pq-partial","hndl":false,"summary":"negotiated_pq_hybrid(+40)"},"error":""}
```

Block order is the encoders' contract (pinned by the goldens; the key order
in the JSONL matches):

| Block | Fields |
|---|---|
| `target` | `input`, `host`, `ip`, `port`, `ptr`, `sni_used` |
| `handshake` | `negotiated` (group id), `group_name`, `group_class`, `suite`, `version`, `alpn_neg` |
| `quic` | `attempted`, `state` (negotiated · handshaked · refused · mismatch · skipped · udp_blocked), `negotiated`, `group_name`, `group_class`, `discovered{alt_svc_h3, h3_direct}`; the optional pair `udp_blocked`, `mismatch` encodes omitempty (absent = consistent) |
| `cert` | `sig_alg`, `sig_pq`, `key_alg`, `key_pq`, `dual` |
| `pq` | `score` (0–100), `label` (bands: `pq-ready` ≥ 80, `pq-ready-hybrid` ≥ 60, `pq-partial` ≥ 40, `pq-missing` ≥ 1; a scan-error surfaces as 0 with `error`), `hndl` (the harvest-now-decrypt-later flag on an obsolete-draft acceptance), `summary` (the rule trail) |
| `deep` | deep mode and the pq offer set: `mode` (standard · full · pq), `attempted`, `ok`, `rejected`, `findings[]{probe, result (accepted · rejected · refused · error), detail} — on `mode: "pq"` the findings are the forced PQ offer set's per-probe observations |
| `error` | per-target error string (an unreachable endpoint is a record, not a process failure; the `quic`/`cert`/`pq` blocks above carry zero-populated halves on error records — every record class validates against `docs/schema-v1.json` as-is) |

The CSV form is the flat 25-column projection of the same record (the header
order is the contract, also pinned by the goldens): `target, host, port,
ptr, sni, negotiated, group_name, group_class, suite, version, alpn,
quic_state, quic_group, udp_blocked, cert_sig_alg, cert_sig_pq,
cert_key_alg, cert_key_pq, cert_dual, pq_score, pq_label, pq_hndl,
pq_summary, error, ts`.

- Flags: `-json`, `-jsonl`, `-csv`, `-text`, `-o file`, `-urls` (emit `scheme://host:port` for nuclei), `-fields` selection, `-certs-dir` (write end-entity PEMs for later tooling). The shipped output: the run collects the records and encodes at completion, records in composed input order; stdout carries results only, progress and notes stream to stderr. `-sorted` (buffered, input-ordered output for human review and diff chains; planned) names the explicit ordering flag for the streaming surface.
- Chain examples (verbatim reference implementations, Section 6).

### 5.8 Concurrency and performance architecture

*(Full treatment in Section 7. The note: the scale is a product
requirement, not an implementation note. The tool's identity is "small
and fast"; the pipeline design precedes the probes.)*

## 6. Chaining reference implementations

```mermaid
flowchart LR
  subgraph DISC["Discovery layer - compose, not rebuild"]
    S[subfinder - domains]
    N[naabu - host:port truth]
    M[masscan / zmap - internet port sweep]
  end
  subgraph PQ["pqscan - cipher-configuration plane"]
    P1["fast - 1 handshake"]
    P2["deep - offer-one matrix: ≤24 standard, full = the complete matrix"]
    P3["pq - the PQ offer set + ratings"]
  end
  subgraph SINK["Downstream"]
    J[jq triage / diffs]
    U[nuclei - tls tags]
    R[CSV / WAL / CI gate]
  end
  S --> P1
  N --> P1
  M --> P1
  P1 --> P2
  P1 --> P3
  P2 --> J
  P3 --> U
  P3 --> R
```

The composition contract, as concrete commands. The four implemented chains
(subfinder, httpx text, naabu, nuclei) run verbatim; the masscan chain below
is planned design. `pqscan` reads upstream output as input lines and never
requires a flag unless a format needs disambiguation.

- **subfinder → pqscan (direct: the names pipe through):**

```bash
subfinder -d example.com -silent | pqscan -mode fast -jsonl -o assets.jsonl
```

- **subfinder → httpx → pqscan (keep only live HTTPS endpoints):**

```bash
subfinder -d example.com -silent \
  | httpx -silent -ports 443,8443 -p 443,8443 -no-color \
  | pqscan -mode deep -jsonl -o deep.jsonl
```

  (httpx text-mode lines carry host-URI shapes; the built-in parser
  strips the scheme and the status decorations. `-from-httpx` reads the
  TEXT dialect only — the contract of the pinned capture command
  `httpx -silent -ports 443,8443 -p 443,8443 -no-color` (targets on
  stdin). The boundary note: a httpx `-csv` run refuses here per the
  documented boundary — the import contract is the pinned text command.)

- **naabu (port truth) → pqscan (cipher truth):**

```bash
naabu -l domains.txt -p 443,8443,465,993 -silent \
  | pqscan -from-naabu -mode fast -jsonl
```

- **masscan/zmap (internet-scale port discovery) → pqscan (TLS/PQC pass).** Planned design: no masscan parser ships today, so the command below does not run against the current binary:

```bash
masscan -p 443 -iL cidrs.txt --rate=100000 --open-only -oX - \
  | pqscan -shard 1/4 -mode fast -ptr -rate 20000 -jsonl -o shard1.jsonl
```

- **Output → jq triage (who is NOT pq-ready):**

```bash
pqscan -l targets.txt -mode pq -jsonl \
  | jq -r 'select(.pq.label != "pq-ready") | [.target.host, .pq.label, .pq.score, .pq.summary] | @tsv'
```

- **Output → nuclei (only h2-speaking, pq-ready hosts):**

```bash
pqscan -l assets.txt -mode fast -urls \
  | nuclei -silent -tags tls
```

- **nuclei → pqscan (the import: the findings' hosts).** The import joins the adapter contract with the pinned-capture doctrine's one command, version-stamped — `nuclei -l hosts.txt -silent -j` (the captured nuclei help confirms `-l`, `-silent`, `-j`):

```bash
nuclei -l hosts.txt -silent -j > findings.jsonl
```

  pqscan's import side is the implemented `-from-nuclei` adapter ([§8 — CLI surface](#8-cli-surface)'s
  Targeting row; the pinned capture `nuclei -l hosts.txt -silent -j`): the
  findings JSONL reads as target lines — each finding's `matched-at` (the
  `url` field as the fallback) contributes its host:port under the one
  dedupe. The reverse direction (`pqscan -urls | nuclei -silent -tags
  tls`, above) carries its own traffic out.

- **The weekly PQ job over the organization:** run
  `pqscan -l targets.txt -mode pq -jsonl | diff yesterday.jsonl -` on a
  schedule, or run it in CI against a pinned list; pqscan's deterministic
  ordering (`-sorted`) makes the diffs meaningful.

## 7. The hard part: async architecture and throughput (first-class)

A cipher scanner is not a web scraper: the work is thousands of *short,
RTT-dominated, failure-rich* network round-trips whose failures carry
information (a rejection is a result). The architecture exists to make the
*failure case* and the *tail* fast, not only the success path.

### 7.1 Model first: where time actually goes

Per fast-mode handshake, end to end:

```
L ≈ connect_rtt (1) + tls13_handshake_rtt (1)   [2-RTT floor; TLS 1.2 = 2 handshk RTT]
    + server_compute (~50–300 ms typical, CDN edge; +1 RTT when HRR required)
    + client_crypto (MLKEM-768 encap ~0.05–0.15 ms; negligible)
```

At RTT 60 ms: L ≈ 170–400 ms. The throughput of a pool of W concurrent connections is `T ≈ W / L` — *not* cores × something. Concretely: W = 50,000 in-flight, L = 0.3 s ⇒ a ~165k handshakes/s
ceiling. The real-world caps (DNS, dial syscalls, client crypto + GC,
etiquette) bind first. Client-side crypto is ~0.2–0.6 ms/handshake in Go
⇒ the CPU-bound ceiling ≈ 2–4k handshakes/s/core. **The conclusion: a
bounded-parallel pipeline, with W tuned to the CPU and the ethics caps.
The language choice is then not the constraint.** This math drives every
budget below and is re-measured, never assumed.

### 7.2 Pipeline shape (five stages, all bounded, all streaming)

```mermaid
flowchart TB
  A1[flags / files] --> A2[stdin]
  A2 --> A3["1 ingest: grammar parse + dedupe"]
  A3 --> B0["2 enrich: shard filter + DNS pool (A/AAAA/PTR)"]
  B0 --> C0["3 scheduler: fair target queue + plan builder"]
  C0 --> D0["4 TCP engine - crypto/tls + raw first-flight (uTLS planned)"]
  C0 --> D2["4 QUIC engine - quic-go"]
  D0 --> E0["5 classify + score + WAL + encoders"]
  D2 --> E0
  E0 --> OUT[jsonl / csv / text / urls - streamed]
  C0 -.AIMD + circuit breakers.-> C0
```

Design rules:

- **No stage ever blocks its producer on a slow individual item.** Each stage is a goroutine pool pulling from a bounded channel. Ingest never waits on DNS; the scheduler never waits on a handshake; the encoder never waits on a handshake (the WAL takes the writes, then the encoders drain).
- **No unordered goroutine spread.** Concurrency is worker pools over channels with explicit budgets (Section 7.3); never one goroutine per target with unlimited fan-out.
- **Streaming is the design default.** A record emits the moment its target's plan completes (planned); the shipped run encodes at completion, records in composed input order, and `-sorted` keeps the explicit ordering name for that surface.
- **Cancellation is pervasive.** Every probe carries the deadline ladder;
  every stage honours the context cancellation. The Ctrl-C drain, the
  consistent WAL and exit code 130 stay a planned design item (the tree
  carries no SIGINT handler yet).

### 7.3 Budgets and fairness (the numbers that make it fast *and* safe)

| Budget | Default | Rationale |
|---|---|---|
| Global in-flight connections | 1 (`-threads`, the sequential engine); the designed 50,000 CPU-tuned pool stays a planned budget | `T ≈ W/L`; 50k ⇒ ~2 GB RAM with 20–40 KB/conn |
| TCP in-flight | 40k (planned) | quic-go needs more RAM per conn |
| QUIC in-flight | 10k (planned) | per-conn goroutines + timer wheel are heavier |
| Deep-mode probes per target (concurrent) | 6–8 (planned) | one host ≠ 64 handshakes at once; the low depth keeps the server-side rate kicks out |
| Per-subnet (/24) concurrent | 64 (planned) | NAT/policy devices fail closed; breakers catch the rest |
| Global rate cap | `-rate 0` = uncapped (the shipped default); the designed 20k/s etiquette cap stays a planned budget | internet recipes use ≤ 5 conns/IP/s |
| DNS in-flight | the bounded pool over the system resolver: 4 workers, a 2 s budget, a 1024-entry LRU (shipped); the 256-entry EWMA pool stays planned | PTR storms must not starve handshakes — separate budget |
| Breaker | 3 consecutive failures open; the host cools 15 s (shipped) | per-host keyed; the per-/24 and per-ASN breaker classes stay planned |
| Handshake deadline ladder | probe total 8 s (shipped); the ±20 % jitter and the connect 2 s / handshake 4 s split stay planned | the ladder bounds the tail |
| Retries | 1, transient-only (RST/timeout) (planned) | the tree carries no retry pass; protocol rejections are results, never retried |
| Result channel | the window-depth buffer (shipped); the designed 10k-entry backpressure queue stays planned | WAL keeps flushes off the hot path |

**Adaptive concurrency (AIMD) + circuit breakers.** The window ramps from 1 toward its `-threads` ceiling (it grows one step per successful target, the shipped behavior); the designed 50,000-cap pool stays a planned budget. On an error-rate spike (the timeout/conn-fail ratio) it halves, and recovers additively on success streaks. Per-host breakers (the shipped keying): 3 consecutive probe failures open; the host cools 15 s. The per-/24 and per-ASN breaker classes stay planned. A cooled host's results carry `skipped` with a reason (never silent). The target queue is `weighted-fair`, so one pathological /24 cannot starve the run.

**Fairness inside a target (deep mode).** The per-target plans run through a local scheduler: the probes are cheap stateless handshakes, so the depth is bounded by *plan length × per-probe latency*, never by a lock or a queue; the probe results feed the plan builder (Section 7.4), which prunes the redundant probes in-flight.

```mermaid
sequenceDiagram
  autonumber
  participant Q as Target queue (weighted fair)
  participant E as Per-target executor
  participant S as TCP engine (crypto/tls + raw first-flight, uTLS planned)
  participant QU as QUIC engine (quic-go)
  participant C as Classifier + WAL
  Q->>E: pull target (budgets: 50k TCP / 10k QUIC in flight)
  E->>S: profile handshake (connect 2s, handshake 4s)
  S-->>E: version, suite, group, ALPN, cert
  E->>S: plan phase 2 (6-8 concurrent probes, 8s + 20% jitter)
  S-->>E: accept/reject per probe (rejections are results)
  E->>QU: h3 direct probe (hinted or -quic-always)
  QU-->>E: QUIC version + negotiated group
  E->>C: record (WAL append, fsync-batched 1s)
  C-->>Q: next target immediately (no head-of-line)
  C-->>C: encoders stream jsonl
```

### 7.4 Deep-mode scheduling (the probe-plan DAG)

```mermaid
flowchart TD
  P[profile handshake<br/>version, suite, group, ALPN, cert] --> Q{server chose<br/>pq_hybrid group?}
  Q -- yes --> R1[skip pq-forced probes<br/>probe remaining groups + sigalgs]
  Q -- no --> R2[pq forced-group offer set<br/>4588, 4587, 4589, mlkem pure, drafts]
  R1 --> S[suite matrix<br/>1.0-1.2: offer-one/observe<br/>1.3: fixed set accepted?]
  R2 --> S
  S --> T[sigalg matrix incl. mldsa, composite]
  T --> U[feature probes: HRR, 0-RTT,<br/>resumption xN, SCSV, renegotiation]
  U --> V[quic plane if hinted or -quic-always]
  V --> W[classify + score + emit]
```

- Phase 1 is one handshake; its result prunes phase 2 (e.g., a suite already negotiating is skipped; groups the server re-routed via HRR are marked).
- Default plan ≤ 24 probes/target; `-deep full` unlocks ~120.
- The PQ offer set runs even on `classic` servers: the fact "does the stack accept 4588 when forced" is the actionable fact across every target.

### 7.5 QUIC engine specifics

- quic-go v0.5x with `tls.Config` carrying the same group/sig control as TCP; version v1/v2, ALPN `h3`.
- The deep census plans the RFC 9369 transport-version rung (the v2-only offer on UDP/443; the negotiated version names the finding) and the functional h3 rung on every QUIC-gated target: the SETTINGS frame, then one HTTP/3 GET through the pinned quic-go h3 stack. A negotiated handshake that carries no functional h3 layer records its own finding class.
- QUIC probes run on: the explicit `-quic-always`, or an Alt-Svc h3 hint from fast mode (the hint gate). Raw-internet mode runs QUIC only for hinted hosts by default (UDP half-open scans elsewhere stay a v2 idea, not the default).
- In-flight budget separate (10k) because quic-go's per-conn goroutine + timer cost ≈ 5× TCP; budget auto-derived at startup from the measured constants (like TCP's).
- UDP-outbound-blocked networks detected in probes ⇒ `udp_blocked` reported rather than retried.

### 7.6 No head-of-line anywhere (the discipline list)

DNS/PTR enrichment never delays the handshake stream (SNI-less IP handshakes run in parallel; the PTR result upgrades the record when it arrives in time — `-sni ptr-then-ip` re-handshakes only when the PTR arrives after the initial SNI-less attempt reported a "default cert" mismatch risk). The encoders never wait on disk: the WAL is append-only, fsync-batched (every 1,000 records or 1 s). The scheduler never waits on a slow *target* (the plans finish through the deadlines). The *tool* never waits on the *last* slow target (the Ctrl-C drain takes seconds, within the deadline ladder). `-resume` replays the WAL: the completed-target set is a compact on-disk set (exact until 4 M entries, then spilled), so an internet pass interrupted at hour four resumes in seconds.

### 7.7 Memory, allocation, GC discipline

- Handshake buffers via `sync.Pool` (4–16 KB), pre-sized hello templates per fingerprint preset; codepoint→name maps as static arrays, no Sprintf in the hot path.
- JSONL encoder is hand-rolled for the hot record (no reflection): ~3× less alloc than `encoding/json` marshal paths.
- `GOMEMLIMIT` set by default from the W budget; `GOGC` 300; optional `GOGC=off` + `FreeOSMemory` in long internet passes (benchmarked before release, never assumed).
- Target: < 4 GB RSS at 50k TCP + 10k QUIC in-flight including result/WAL buffers — measured in CI perf suite (Section 10.3).

### 7.8 Benchmarks and SLOs (CI-enforced)

| Metric | SLO (measured) |
|---|---|
| fast-mode handshakes/s/core vs cloudflare.com | ≥ 2,500 |
| fast-mode aggregate, 16 cores, rate 20k/s | sustained 30 min, W stable |
| deep-mode probes/s (mixed real hosts) | ≥ 100 |
| `deep` full-matrix per host, 60 ms RTT | ≤ 25 s p50 |
| QUIC handshakes/s/core | ≥ 1,000 |
| p95 per-target completion, fast mode under load | < 15 s |
| RSS @ 50k/10k in-flight | < 4 GB |
| Resume replay of a 10 M-record WAL | < 60 s |

Comparative baselines, recorded: zgrab2, sslyze, cryptonice, gnutls-cli-debug (per-target depth), httpx (raw churn). The repo publishes the harness and the numbers. zgrab2 leads on raw churn; this tool leads on per-target depth at chainable scale.

## 8. CLI surface

The standing parity census lives in
`docs/surface-census.md`: every [§8 — CLI surface](#8-cli-surface) flag ↔ its USAGE
row ↔ its implemented state, with the pinned reference-tool captures.
`scripts/check_spec_usage_parity.sh` guards it.

- `pqscan -u example.com` — the zero-configuration entry.
- Targeting: `-u`, `-l`, `-cidr`, `-p`, `-from-httpx`, `-from-naabu`, `-from-nuclei` (the pinned nuclei capture: `nuclei -l hosts.txt -silent -j`), `-shard i/n`, `-resume`
- Modes: `-mode fast|deep|pq|selftest`, `-deep standard|full`, `-quic-always`, `-quic-off`, `-http`
- Probes: `-probe-suite`, `-probe-version`, `-probe-group`, `-probe-sigalgs` (force sets), `-client-fingerprint chrome|firefox|safari|ios|gotls`, `-jarm`
- TLS knobs: `-sni auto|ptr-then-ip|ip-only|strict-sni`, `-ptr`, `-timeout`, `-connect-timeout`, `-retries`
- Performance: `-threads` (engine workers), `-c` (in-flight cap), `-rate`, `-dns-threads`, `-stats`
- Output: `-json`, `-jsonl`, `-csv`, `-urls`, `-text` (default; the format-parity surface: `deep=<plan|pq>:<N>p/<N>ok/<N>rej` — the executed deep plan's counts, the forced PQ offer set's counts on the same tail for `-mode pq` —, `cert=<sig>/<key>` with `+pq-sig/+pq-key/+dual`, `ptr=/sni=`, `pq=<label>(<score>)` all appear on the line when present so the human format carries the same detail jsonl does), `-o`, `-fields`, `-certs-dir`, `-explain` (the plain-language reading under each `-text` line), `-silent`, `-sorted` (buffered input order for review and diffs; planned — the shipped run encodes at completion, records in composed input order)
- Shells: `-completion bash|zsh` (the completion script on stdout, generated from the same surface the help renders)
- Legacy module: `-legacy module=heartbleed,ccs,robot,sslv3` (opt-in, off by default)
- Config: `-config pqscan.yaml` (org profiles: default ports, budgets, probes, output path); env overrides `PQSCAN_*`; `-h2c`/`-http2` never needed (ALPN is automatic).

## 9. Milestones

The milestone list lived in this section through the `2026.01`
candidates; the record lives in the repository's milestones and the
closed issue register. The current truth: the releases and the live
CLI surface.

## 10. Test and verification strategy

**Test-first is the merge gate ([ADR-0002](adr/0002-watched-red-merge-gate.md)):** every behavioural change goes in as a watched RED→GREEN pair — the failing test exists and runs before the implementation, the RED output is recorded verbatim in the PR body, and CI re-proves the green suite. Rejections and observations of hostile input are results; their tests are fixtures first.

### 10.1 Correctness fixtures

- **badssl.com subdomain matrix** (expired, untrusted, suite-hostile, version-hostile, mismatch, RC4/3DES hosts) — expected results checked per probe; regressions fail CI.
- **PQC ground truth:** Google-hosted and Cloudflare-hosted PQ test endpoints (known 4588-negotiating), a local OpenSSL/BoringSSL TLS 1.3 config matrix *as owned fixtures* (suite/group/sigalg per config), local Go servers serving ML-DSA/composite certs where registries permit.
- **Differential:** gnutls-cli-debug + sslyze vs pqscan on the fixture matrix — ratings must agree, or a written exception records *why* the pqscan read is the correct one (e.g., the PQ groups gnutls cannot construct).

### 10.2 Protocol truth

- QUIC results validated with Wireshark-visible handshakes on fixtures; h3 presence cross-checked against Alt-Svc (mismatches reported explicitly: "Alt-Svc says h3, direct QUIC says no" is a finding, not an error).
- TLS-version/suite decisions double-checked against raw hello parsing when uTLS and crypto/tls disagree.

### 10.3 Performance and resilience

- CI perf suite (Section 7.8 SLOs) against a local multi-port TLS server farm + controlled-latency container (`tc`), no external network dependence.
- Chaos probes: mid-handshake RST floods, black-holing, resolver failures, WAL unmount — invariants: no crash, WAL consistent, resume replays, breakers trip and recover.

### 10.4 Ethics and rate safety (shipped, documented)

- Conservative defaults (the shipped engine: `-rate 0` = uncapped, `-threads 1`, the 15 s breaker cooldown, the 8 s probe timeout; the designed ±20 % jitter stays planned); the designed 20k/s rate cap and the per-subnet concurrency stay planned budgets. The `-rate` flag raises the pace inside controlled environments.
- README section: the legal/ethical notes for mass scanning, the opt-out contact, plain framing per the zmap/masscan practice. The scan operator owns the ethics; the tool enforces the conservative defaults by construction, never by a policy claim.

## 11. Risks and mitigations

| Risk | Mitigation |
|---|---|
| crypto/tls/uTLS drift or API changes break group forcing | the pinned capability run re-proves both stacks; CI runs the capability matrix nightly; vendor-lock fences in go.mod; IANA regen pipeline makes codepoint drift a rebuild |
| SNI-less IP handshakes return CDN default certs → misleading ratings | `-strict-sni` rating flag; SNI-less records carry `sni_used=false` and get the `provisional` badge unless strict mode |
| Middleboxes choke on large PQ ClientHello (tldr.fail class) | Recorded as `clienthello_too_large` observed state; fast mode can fall back to classic hello and re-probe (flag `-pq-fallback`, default on fast mode for raw IP scans) |
| quic-go budget blowout on internet scale | Separate QUIC budget, hint-gated probing, live measurements drive W_q |
| Deep mode on millions of hosts is nonsense time | Explicit guidance + `-mode fast` default; docs include the sampling recipe (deep on top-N ASNs, fast everywhere); rate/etiquette docs |
| Legal/abuse of mass scanning | Defaults + docs per Section 10.4; no bundled 'internet scan' one-liner; shard support but the user owns the ethics |
| Single-maintainer risk | MIT, small module surface, probe matrix as data (not code) so contributors add probes without touching engines |

## 12. Success metrics

- **Adoption:** the tool runs as the TLS/PQC stage in real chains (star counts are not the measure; the watch: external issues, recipe PRs).
- **Correctness:** fixture-matrix pass rate 100 %; differential exceptions documented and < 5 % of categories.
- **Performance:** the SLO table green in CI per cut; the real-world read: one box, fast mode, 10 M targets < 24 h at the default caps.
- **Utility:** the scheduled PQ job (mode `pq`) gives diff-able ratings across the target set; adoption starts with the maintainers' own target set.

## 13. Repository layout (initial)

```
pqscan/
  cmd/pqscan/            # main, flag plumbing, config
  internal/tlsx/         # tcp+utls client, hello templates
  internal/quicx/        # quic-go engine
  internal/probe/        # probe plans, executors, deadline ladder
  internal/classify/     # IANA regen tables, taxonomy, scoring
  internal/resolver/     # DNS pool, PTR, caches
  internal/target/       # grammar, dedupe, shard, resume set
  internal/out/          # encoders (jsonl/csv/text/urls), WAL
  internal/legacy/       # optional module (heartbleed/ccs/robot/sslv3)
  build/                 # release packaging (goreleaser), CI perf harness
  docs/spec.md           # this document (repo master)
  tests/fixtures/        # server configs, badssl expectations, IANA snapshots
```

## Appendix A. PQC codepoint reference (snapshot)

*(Snapshot dated 2026-10-15 from IANA TLS Parameters; the build regenerates from the registry CSV — the table must never be hand-edited in code.)*

Supported groups (TLS 1.3 plane):

| Value | Name | Class |
|---|---|---|
| 4585 | SecP256r1MLKEM512 | pq_hybrid |
| 4586 | MLKEM512X25519 | pq_hybrid |
| 4587 | SecP256r1MLKEM768 | pq_hybrid (RFC 10024) |
| 4588 | X25519MLKEM768 | pq_hybrid (RFC 10024, Recommended) |
| 4589 | SecP384r1MLKEM1024 | pq_hybrid (RFC 10024) |
| 4590 | curveSM2MLKEM768 | hybrid (SM2 family) |
| 513/514 | MLKEM768 / MLKEM1024 (pure) | pq_pure (draft-ietf-tls-mlkem) |
| 25497 | X25519Kyber768Draft00 | pq_hybrid_draft (OBSOLETE — compat oracle) |
| 25498 | SecP256r1Kyber768Draft00 | pq_hybrid_draft (OBSOLETE — compat oracle) |

Signature schemes: `mldsa44(0x0904)`, `mldsa65(0x0905)`, `mldsa87(0x0906)` (draft-ietf-tls-mldsa); SLH-DSA schemes (draft-reddy-tls-slhdsa, FIPS 205); composite ML-DSA family (draft-reddy-tls-composite-mldsa); dual-cert `dual_signature_algorithms` extension (draft-yusef-tls-pqt-dual-certs). Certificate OIDs: ML-DSA-44/65/87 = `2.16.840.1.101.3.4.3.17–19` (RFC 9881). Key standards: FIPS 203/204/205; TLS 1.3 = RFC 9846; hybrid design framework = draft-ietf-tls-hybrid-design; QUIC v1 = RFC 9000, QUIC v2 = RFC 9369; HQC (KEM, selected 2025) — watchlist, no codepoint yet.

## Appendix B. Naming

`pqscan` — 6 letters, one grep-able token, inside the import toolset's naming grammar (`httpx`, `nuclei`, `naabu`, `katana` — short, one-word, lowercase). The name stays as the working name; the `pq` mode reads as the focus.
