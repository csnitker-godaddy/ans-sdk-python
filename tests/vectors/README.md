# Shared SDK vectors for spec-v0.1

These JSON files are SDK tests. The [tagged ANS examples](https://github.com/agentnameservice/ans-spec/tree/spec-v0.1/spec/examples) are exercised separately by [test_tagged.py](../test_tagged.py). The tag supplies worked examples and an [ANS-6 §10 case list](https://github.com/agentnameservice/ans-spec/blob/db5454c891a37b59ccb3e50bd59e8973db2c9ccf/spec/ans-6-agent-authentication.md#L1119-L1155). It has no standalone executable ANS-6 vector bundle.

Each file contains an array of cases or one case with the same three members. Each `id` is unique in this directory. Supply `input` to the operation below. `expected.valid` indicates acceptance, and additional expected fields are exact assertions. Times are Unix seconds. Binary values are standard padded base64. PEM strings, DNS records, C2SP verifier lines, fingerprints and compact JWS strings retain their protocol encodings. Decode `content` before hashing. The empty string encodes zero octets.

| File | Operation |
| --- | --- |
| `names.json` | Parse the full name into a lowercased host and bare version. |
| `registration.json` | Validate a registration wire object. A valid request round trips exactly. Fields named in `absent` must stay absent. |
| `discovery.json` | Parse one TXT or SVCB presentation value at the given host. A null expected version means the row is host-wide. |
| `local-log.json` | Two complete, synthetic cases, `caller` and `callee`. Verify each signed pair at `now`, walk its proof and compare the root to the signed checkpoint. Certificates and CAs are DER. |
| `rust-scitt.json` | Verify the historical V1 pair at the captured clock. Check the computed root, index, size, name, fingerprints and expiry. There is no matching signed checkpoint in this fixture. |
| `scitt.json` | Copy the `input` from the `local-log.json` case named by `artifacts`. Override fields present in this case, then verify the receipt and token together. |
| `badge.json` | Use the referenced local badge with its computed `status` set to the case value. Match the host and DNS-selected version, then bind the indicated role's certificate from `peerLeaf` at `now`. TLS possession is tested separately. |
| `identity.json` | In a fresh identity stream, observe `prior` entries in order, then verify the operator proofs and current `keysLogId` on `badge`. Treat these views as obtained over trusted log HTTPS. Only use a configured `raId` when supplied. |
| `dpop.json` | Attach `receipt` and `statusToken` from the referenced case as HTTP headers. An explicit `statusToken` overrides the referenced token. Use its clock, a fresh replay store, the given method, URL, trusted authorities, proof and optional Authorization. `content` is already de-framed and still content-coded. Every case is independent. |

All synthetic keys are public test data. The P-256 private scalars used for the synthetic log, producer, identity CA and server CA are 103, 104, 101 and 102. The caller uses 110 and 120 for identity and server certificates, the callee 111 and 121. Never use these keys for a deployment. The local signed leaves share a two-entry Merkle tree. The tests also exercise real TLS handshakes, changing transfer framing, duplicate header pairs, concurrent replays, cache expiry and HTTP failures outside the portable cases.

The `x5c-*` cases in `dpop.json` use a second leaf with the same P-256 key and a different certificate fingerprint. All except `x5c-unlisted` supply a signed token covering both leaves. Some cases intentionally pair valid signatures with a wrong URI or an out-of-window certificate. For `x5c-uri-only`, `expected.valid` covers Method B and `expected.mtls` covers the same leaf under Method A. The signed token covers the leaf. Its full URI is present and the DNS SAN is absent. These SDK cases require full ANSName equality under [ANS-6 §7.5](https://github.com/agentnameservice/ans-spec/blob/db5454c891a37b59ccb3e50bd59e8973db2c9ccf/spec/ans-6-agent-authentication.md#L741-L759).

The `go-*` and `rust-*` cases in `dpop.json` use proofs produced with [the Go signer](https://github.com/agentnameservice/ans-sdk-go/blob/8025b79812ecc9423291e804fa69595aa887862a/pop/sign.go) and [the Rust signer](https://github.com/agentnameservice/ans-sdk-rust/blob/7b2315024983f89593940214d9ed336ce3bf28a4/crates/ans-verify/src/pop/sign.rs) using the public caller fixture, its clock and the access token `example`. Their edited variants change the received content and retain the original signed proof. Running these cases requires only Python.

## Attribution

The verifier line, receipt and status-token bytes in `rust-scitt.json` come unmodified from [the pinned Rust SDK test](https://github.com/agentnameservice/ans-sdk-rust/blob/7b2315024983f89593940214d9ed336ce3bf28a4/crates/ans-verify/tests/scitt_real_data.rs). The JSON container, test time and expectations are SDK test data. The artifact hostnames supply no application defaults. See the Rust SDK's [license](https://github.com/agentnameservice/ans-sdk-rust/blob/7b2315024983f89593940214d9ed336ce3bf28a4/LICENSE), [notice](https://github.com/agentnameservice/ans-sdk-rust/blob/7b2315024983f89593940214d9ed336ce3bf28a4/NOTICE), and [retained legacy MIT terms](../../LICENSES/MIT.txt).
