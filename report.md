# Postfiatd hybrid key-combiner security assessment

Pinned upstream: `postfiatorg/postfiatd`
`0085a1ff885d6a446369cf73a4430f75af22be55`. [source]/[modelled]
labels; combiner design is proposed, not upstream code.

## Current paths [source]

| Path | Evidence |
|---|---|
| Peer TLS via Boost.Beast ssl_stream, verify_none | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/overlay/detail/ConnectAttempt.cpp#L175 |
| Session binding from TLS Finished hashes, SHA-512-half | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/overlay/detail/Handshake.cpp#L148-L174 |
| Session-Signature by secp256k1 node identity | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/overlay/detail/Handshake.cpp#L203-L205 |
| ML-KEM in overlay/libxrpl | absent (0 grep hits at pinned commit) |

## Combiner design [modelled]

session_key = HKDF-SHA256(ikm = X25519_ss || ML-KEM-768_ss,
salt = SHA256(transcript), info = "postfiatd-hybrid-v1").
Security goal: key is secure if either component is secure
(standard hybrid combiner property, provided both inputs are
independent and the KDF is PRF-secure); transcript in salt binds
negotiated group + identities, so stripping/downgrade changes the key.
FIPS 203 basis: ML-KEM-768 ek 1184 B, ct 1088 B, ss 32 B, implicit
rejection on tampered ciphertext.

Harness cases (`evidence/harness.log`, real X25519 + real ML-KEM-768
via kyber-py, HKDF implemented in harness): correct-hybrid ACCEPT
(peers derive identical key), classical-only-fallback REJECT
(policy), ciphertext-tamper REJECT (implicit rejection -> key
confirmation mismatch), transcript-mismatch REJECT.

## Findings (severity)

1. **HIGH** [source] No PQ component today: classical-only key
   establishment is harvest-now-decrypt-later exposed.
2. **HIGH** [modelled] Fallback must be policy-rejected once hybrid
   is advertised, or an active attacker strips ML-KEM and the
   combiner silently degrades to classical.
3. **MEDIUM** [modelled] Transcript binding is essential: without
   salt binding, negotiated-group tampering is undetectable at the
   key layer (harness transcript case).
4. **MEDIUM** [source] Session-Signature identity is secp256k1-only;
   hybrid KEM without PQ identity still leaves authentication
   quantum-vulnerable.
5. **LOW** [modelled] Combiner adds ~2.3 KB handshake bytes
   (1184+1088) — acceptable, but middlebox/fragmentation testing
   needed before rollout (not tested here).

## Remediation

Advertise hybrid capability in signed headers, reject fallback for
advertising peers, bind transcript into HKDF salt and
Session-Signature, dual-sign identity during transition, test
handshake size on real paths.

Claim-to-evidence: inventory → permalinks; cases → harness.log;
digests → evidence/SHA256SUMS. Measured: X25519/ML-KEM agreement and
key inequality in tamper/transcript cases. Modelled: policy
rejections, deployment properties.
