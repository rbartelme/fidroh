# Cryptography in fidroh

This file lists every cryptographic primitive fidroh relies on, where it is used, and how it holds up against a future quantum computer. It follows the "inventory, assess, then migrate" approach NSA recommends for the move to post-quantum cryptography (Dec 2026).

fidroh is young and **has not been audited**. If you find a problem, please open an issue or contact the maintainer privately before disclosing.

## Summary

| Layer | Primitive | Where | Quantum status |
| --- | --- | --- | --- |
| Transport key exchange | X25519 (TLS 1.3 via rustls, inside iroh QUIC) | every connection | **Vulnerable** to harvest-now-decrypt-later. Hybrid X25519 + ML-KEM-768 planned for 0.1.2 |
| Transport encryption | AES-GCM / ChaCha20-Poly1305 (TLS 1.3 suites) | every connection | OK (256-bit keys keep a large margin) |
| Endpoint identity | Ed25519 (iroh `SecretKey`, raw public keys in TLS) | `secret.key`, `EndpointId` | Vulnerable (forgery needs a live quantum attack). Depends on iroh |
| Address lookup | Ed25519-signed pkarr / DNS records (iroh) | publishing the relay URL | Vulnerable; worst case is misdirection, since TLS still checks the key |
| User login | FIDO2 ES256 (ECDSA P-256 + SHA-256) or EdDSA (Ed25519) | `fido::verify` | Vulnerable; hardware can't be upgraded (see below) |
| Hashing | SHA-256 | rpIdHash, clientDataHash | OK |
| Nonce | 32 random bytes per login | `Msg::Challenge` | OK |

## Transport

- fidroh tunnels over [iroh](https://iroh.computer) 1.3: QUIC with TLS 1.3, ALPN `fidroh/1`.
- **No certificate authorities.** Each side authenticates with a raw Ed25519 public key. The `EndpointId` *is* that key, so the client is pinned to the server it dialed. Corporate TLS inspection or a rogue root certificate can't intercept it.
- **Relays** (n0's by default) forward QUIC packets that are already encrypted. They see metadata (who connects, when, how much) but not content.
- **Key exchange today:** X25519 only. Recorded traffic could be decrypted by a future quantum computer.
- **Planned (0.1.2):** iroh's `tls-aws-lc-rs` feature plus rustls `prefer-post-quantum`, which negotiates **X25519MLKEM768** (RFC 10024). Breaking that needs both X25519 and ML-KEM-768 to fall.
  - iroh plans to make this the default for direct connections and relays in the coming weeks (iroh blog, 2026-12-03). After that it arrives with an iroh upgrade. fidroh's job is then only to *enforce* it.
  - **Cost:** about 1 KiB more in the first packets, so the ClientHello spans two QUIC packets. iroh measured about +27 ms on a 100 ms round trip, with no extra round trips.
  - **Known issue:** iroh reports a bug where graceful connection close can fail with hybrid handshakes (noq#892). fidroh's "login denied" path relies on closing the connection, so it gets a test with PQ enabled.

## Identity on disk

| File | Contents | Protection |
| --- | --- | --- |
| `secret.key` | 32-byte Ed25519 secret key | Mode 0600, created with `create_new`; fidroh refuses to load it if group or other can read it |
| `fidroh.db` (server) | Enrolled devices: endpoint ids, credential ids, **public** keys, signature counters, audit log | Mode 0600 (tightened on open); data folder 0700. Not encrypted: no secrets are stored |

Endpoint ids and enrollment tokens are not secrets. They are enough to find and dial a server, though, so share them only with people you'd enroll.

## Login (FIDO2)

1. **Device check:** the server rejects any endpoint id that isn't enrolled, before sending a challenge. Strangers never get a PIN prompt.
2. **Challenge:** the server sends a fresh 32-byte nonce plus the allowed credential ids.
3. **Binding:** both sides compute

   ```rust
   binding = "fidroh/1" || nonce (32) || client_id (32) || server_id (32)    // 104 bytes
   ```

   The server builds it from the *authenticated* peer id (`conn.remote_id()`) and its own id, never from anything the client claims.
4. **Signing:** the authenticator signs `authData || SHA-256(binding)` (the CTAP2 clientDataHash).
5. **Verification** (`fido::verify`) checks, in order:
   - authData length
   - rpIdHash = SHA-256(`"fidroh.local"`)
   - **UP** (touch) and **UV** (PIN) flags both set
   - the signature counter strictly increases. Counterless authenticators (0 then 0) are allowed. The counter is stored with compare-and-swap.
   - the signature:
     - **ES256:** `p256`, DER signature normalized to low-S, uncompressed SEC1 key
     - **EdDSA:** `ed25519-dalek` `verify_strict`, 32-byte raw key

**What the binding prevents:** replaying a login to another server, relaying it through a man-in-the-middle, and replaying an old login (the nonce is fresh each time).

**Algorithm choice at registration:** EdDSA if the authenticator reports support for it, otherwise ES256.

## What fidroh does *not* protect against

- A compromised laptop or server. Stealing `secret.key` plus your PIN and security key, or malware on either end, defeats any transport.
- **The local hop.** Traffic between your app and `fidroh connect` on `127.0.0.1` is plain TCP. Any local process can use an open tunnel.
- **Metadata**: timing, traffic volume, and who talks to which relay.
- **Authenticator attestation is not verified.** The server trusts the public key it was given at enrollment and can't prove that key lives in hardware.
- Denial of service against a server whose address is known.

## Post-quantum roadmap

| Version | Change | Closes |
| --- | --- | --- |
| 0.1.2 | Hybrid X25519MLKEM768 key exchange: opt in now, then iroh's default once it ships | Harvest-now-decrypt-later on tunnel traffic |
| 0.1.2 | Server flag to refuse classical-only key exchange (e.g. `--require-pq-kex`), using iroh's planned enforce option | Downgrade to classical key exchange |
| 0.2.0 | Software key: Ed25519 + **ML-DSA-65** hybrid signature, both required | Quantum forgery for users who choose the software key |
| 0.2.0 | Algorithm allowlist policy on the server (`--allowed-algs`) | Lets operators drop classical-only logins once alternatives exist |
| Upstream | Post-quantum endpoint ids (format undecided; see the 32-byte note below) | Depends on iroh |
| Upstream | Post-quantum FIDO2 authenticators (ML-DSA in CTAP/COSE) | Depends on hardware vendors; existing keys stay classical for their lifetime |

### Agility built into the protocol

- **ALPN is versioned** (`fidroh/1`). Breaking protocol changes get a new ALPN, and servers can serve both during a transition.
- **`Alg` and `Msg` are postcard enums.** New variants are only ever appended, so old encodings stay valid.
- **Enrollment tokens carry a version prefix** (`fidroh1:`).

**Known assumption that will break: 32-byte endpoint ids.** iroh has said EndpointIds may change for post-quantum identity, and the size and backwards-compatibility plan aren't decided yet (iroh blog, 2026-12-03). fidroh hard-codes 32 bytes in three places:

- `Enrollment.endpoint_id: [u8; 32]` (the token format)
- the `devices` table
- the 104-byte login binding

When iroh's new ids land, fidroh will need:

- a new token prefix
- a store migration
- a new binding layout under a new ALPN (`fidroh/2`)

Until then, code should treat ids as opaque bytes wherever it can.

### CNSA 2.0

fidroh does not target CNSA 2.0. EdDSA and curves below P-384 (which covers Ed25519, X25519 and the YubiKey's P-256) have been outside NSA's approved suites since 2016. That's long-standing policy, not new in the Dec 2026 advisory. Beyond that, two things rule CNSA 2.0 out:

- CNSA 2.0 calls for ML-KEM-1024 and ML-DSA-87. Check NSA's current advisory for the exact list.
- FIDO2/WebAuthn fixes SHA-256 and classical signatures, so a security-key login can't meet it today.

## Planned primitives (not yet in use)

| Primitive | For | Version |
| --- | --- | --- |
| Argon2id + ChaCha20-Poly1305 | Passphrase-encrypted software key file | 0.2.0 |
| SSHSIG (Ed25519, namespace `fidroh`) | Logins signed by an SSH agent such as 1Password | 0.2.0 |
| ML-KEM-768 (hybrid with X25519) | Transport key exchange | 0.1.2 |
| ML-DSA-65 (hybrid with Ed25519) | Software key signatures | 0.2.0 |

## Libraries

| Crate | Use |
| --- | --- |
| `iroh` 1.3 (rustls, quinn) | QUIC, TLS 1.3, endpoint identity, relays, address lookup |
| `p256` 0.14 | ECDSA P-256 verification |
| `ed25519-dalek` 3 | Ed25519 verification |
| `sha2` 0.11 | SHA-256 |
| `rand` 0.10 | Login nonces |
| `ctap-hid-fido2` 3.6 | Talking to the security key (client only, `hardware` feature) |
