# P0.1 DNS Rebinding — Design Spike Report

Date: 2026-12-30. Status: **spike only. No production code was modified.
DNS rebinding is NOT fixed.** Baseline suite before and after spike:
45 passed. All fixtures local (loopback, local CA); no external targets.

## Current resolution and connection sequence (code-read evidence)

1. `ExecutionBroker.fetch` builds an `OperationRequest` and calls
   `PolicyController.evaluate` for the initial URL and every redirect hop.
2. Policy canonicalises the URL, checks scope (scheme/host/port/path,
   exclusions), budget, then calls `is_private_host(host, resolver)`,
   which resolves via `socket.getaddrinfo` and fails closed on
   unresolvable or any non-global answer (incl. CGNAT). **The validated
   IP list is then discarded** — `PolicyDecision` carries only the
   canonical hostname URL.
3. Broker passes `decision.canonical_url` (hostname) to
   `httpx.Client.stream`. httpx/httpcore resolves the hostname **again**
   at connect time, with no binding to the policy-time answer.

Attack path: an attacker-controlled hostname answers a public IP at
policy time (allowed when `allow_private` is false) and a private/
loopback IP at connect time (TTL 0 rebinding), so the broker connects to
an address policy never validated. Scope host matching does not help:
the hostname is in scope; the *address* changed.

Reproduced locally (simulation of the exact sequence): policy resolver
answered `93.184.216.34` (public, allowed); connect-time resolution was
flipped to `127.0.0.1`; the HTTP request succeeded against the loopback
server. Policy validated one IP, connection used another.

## Spike results (executed, 10/10 pass)

Prototype: rewrite request URL host to the pinned IP, set `Host` header
to the original host:port, pass httpx extension `sni_hostname=<host>`.
Local CA + server cert with SAN `DNS:rebind.test` only (no IP SAN).

| Test | Result |
|---|---|
| IPv4 pinned HTTPS to 127.0.0.1, Host/SNI = rebind.test | 200, body ok |
| Server-observed SNI | `rebind.test` (intended hostname) |
| Server-observed Host header | `rebind.test:<port>` preserved |
| SNI hostname mismatch (`wrong.test`) | **Failed closed**: CERTIFICATE_VERIFY_FAILED hostname mismatch |
| Pinned IP without SNI extension | **Failed closed**: IP address mismatch (no IP SAN) |
| IPv6 pinned HTTPS to [::1] | 200, SNI `rebind.test` |
| Policy-time public answer | allowed (as today) |
| Current path second resolution | rebound to 127.0.0.1, request succeeded (the vulnerability) |
| Redirect to out-of-scope hop, pinned prototype | blocked before following |
| Redirect in-scope, pinned prototype | followed, pinning reapplied, 200 |
| Connection pool: 2 pinned requests, same client/IP/SNI | 2 TLS handshakes observed (no silent reuse across extension sets in this httpx/httpcore version) |

Environment: Python 3.12.3, httpx 0.29.0, httpcore 1.0.9, OpenSSL 3.0.13.
Spike script kept outside the repo during the spike; fixtures are
reproducible from this report (local CA, SAN-only cert, SNI callback).

## Design options compared

**A. IP-pinned transport (recommended).** Policy returns the validated
IP set; broker picks one validated IP per hop, rewrites the URL host to
that IP, sets Host + `sni_hostname`, and re-validates + re-pins every
redirect hop. Pros: closes the window by construction; spike proves
Host/SNI/cert verification behave correctly on IPv4+IPv6 with stock
httpx; small, localised change (policy decision + broker fetch).
Cons/risks: multi-IP hosts need a defined selection/fallback policy
(trying the next validated IP on connect failure is safe; resolving
again is not); connection pooling must be keyed so a connection opened
for one hostname/SNI is never reused for another (observed new handshake
per extension set, but this must be regression-tested, and disabling
keep-alive for broker fetches is the conservative default); HTTP/2
coalescing, proxies, and client certificates are out of scope and must
stay disabled; error messages will show IPs, audit logs must keep the
hostname URL as the record of intent.

**B. Fail-closed re-resolution mitigation.** Re-resolve immediately
before connect and abort if the answer set changed. Pros: minimal code.
Cons: narrows but does not close the window (answer can flip between
the second check and connect); adds a false sense of fix; still two
resolutions with different consumers. Acceptable only as a stopgap.

**C. Custom httpcore transport / socket-level pinning.** Most control,
most maintenance: reimplementing connection pooling, TLS, and timeouts
against httpcore internals. Not justified when option A works with
public httpx API (`sni_hostname` extension is the one semi-internal
surface; pin httpx version and regression-test it, already the practice).

## Recommendation

**Implement option A (IP-pinned transport)**, with: validated IPs carried
in `PolicyDecision`; per-hop re-validation and re-pinning; fallback only
across the already-validated IP set; keep-alive disabled or pool-key
regression test; audit logs record hostname URL + pinned IP; tests from
this spike promoted into the suite (rebinding fixture must fail on the
old path and pass on the new, TLS mismatch fail-closed, IPv4+IPv6,
redirect hops). Until that implementation is approved and merged, the
residual window documented in THREAT_MODEL.md remains open.

## Unresolved risks

- httpx `sni_hostname` extension stability across versions (mitigate:
  pinned dependency + regression tests on upgrade).
- Hosts whose validated set mixes IPv4/IPv6 or rotates legitimately
  (CDNs): pinning per hop is correct, but availability behaviour on
  connect failure needs the fallback rule above, tested.
- TLS client-cert / mTLS targets: not supported today, unchanged.
- DNS-over-HTTPS or system resolver differences: policy and connect
  would share the pinned answer, so resolver choice stops mattering for
  safety; it still matters for correctness of the validated set.
