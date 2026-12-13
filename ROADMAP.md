# fidroh roadmap

fidroh is pre-1.0, so version numbers follow this rule:

- **0.1.x**: no change to the wire protocol, enrollment tokens or the database layout. An existing server and laptop keep working together after an upgrade.
- **0.x.0**: allowed to change any of those. Each comes with a migration note, a new token prefix, or a new ALPN (`fidroh/2`, …), so old and new can be told apart.

See [CRYPTO.md](CRYPTO.md) for the cryptography behind the post-quantum items.

## 0.1.0: MVP (tagged)

- Tunnels TCP over iroh. Login needs an enrolled device key **and** a FIDO2 touch plus PIN.
- Strangers are rejected before any challenge, so they never get a PIN prompt.
- SQLite allowlist and enrollment tokens.
- Commands: `id`, `register`, `enroll`, `devices`, `remove`, `serve`, `connect`.
- Server builds without USB code (`--no-default-features`). Tested on x86_64 (WSL) and aarch64 (including DGX Spark).

## 0.1.1: Hardening basics (in progress)

- [x] Database file created 0600; existing ones tightened
- [x] Data folder created 0700, with a warning if an existing one is open to others
- [x] Clear error when the server can't be reached
- [x] Hardened systemd unit (`contrib/fidroh.service`)
- [x] Login handshake split into `login.rs` with a pluggable signer
- [x] Shared test kit (`src/testkit.rs`) for the software test key
- [x] Integration tests with real iroh in-process and no hardware:
  - an enrolled key logs in and bytes round-trip intact
  - a stranger is rejected
  - a wrong security key and a replayed counter are denied
- [ ] Install the systemd unit on a real server and re-enroll

## 0.1.2: Post-quantum transport and review fixes

Post-quantum transport:

- [x] Hybrid **X25519MLKEM768** key exchange, opt-in with the `pq` cargo feature (iroh `tls-aws-lc-rs`, group order set by fidroh). Goes away once iroh ships it as the default
- [x] `--require-pq-kex`: refuse classical-only handshakes. Checks the negotiated group itself; switch to iroh's enforce option when it exists
- [x] Rerun the stranger test with PQ on (iroh reports a close bug with hybrid handshakes, noq#892): passes with iroh 1.3.0
- [ ] Phone-hotspot test (the PQ ClientHello spans two packets)
- [x] `CRYPTO.md` in the repo, linked from the README

Fixes from the design review:

- [x] Sign counter stored before the client is told the result
- [x] Unknown devices no longer write to the audit table
- [x] Public key checked at enrollment; `register` and `enroll` print a fingerprint
- [x] `serve` shuts down cleanly on SIGTERM, and no longer waits on a hung upstream before accepting logins
- [x] `devices` and `remove` don't create a database; `enroll` refuses to rename a device or reuse a credential
- [x] Time limits on opening a route and reaching upstream
- [x] CI: tests and clippy for the server, laptop and `pq` builds

## 0.1.3: Running under another program

- [ ] `fidroh connect --supervised`:
  - ignore Ctrl+C (the parent program handles it)
  - exit on SIGTERM or when stdin closes, so no orphaned tunnels
  - print `ready <addr>` once listening
- [ ] In the spark-agent repo:
  - `-fidroh <server-id>` flag that starts and watches the tunnel
  - `-api-key` / `$VLLM_API_KEY` support

## 0.1.4: Sessions and limits

- [ ] `fidroh remove` ends that device's live sessions
- [ ] `--max-session <duration>`
- [ ] Caps on connections and streams per device, plus rate limits on login attempts
- [ ] Prune or cap the audit table (enrolled devices can still add a row per failed login)
- [ ] Reject non-enrolled peers during the handshake (iroh `after_handshake` hook)

## 0.1.5: Quality of life

- [ ] Server aliases (`fidroh connect homelab`)
- [ ] Backup keys: on connect, try every enrolled credential, not just the first
- [ ] `fidroh routes`
- [ ] `--relay <url>` for a self-hosted relay (e.g. on a VPS, as a DDoS shield)
- [ ] No-publish mode (iroh `presets::Minimal`, connect by ticket)
- [ ] Config file

## 0.2.0: More kinds of authenticator

Changes the token format (`fidroh2:`), the database (a `kind` column) and the wire protocol (new message types).

- [ ] `Authenticator` trait: the YubiKey code becomes one implementation
- [ ] Checksum inside the `fidroh2:` token, so a damaged token is refused instead of relying on the fingerprint
- [ ] **Software key**: Ed25519 in a passphrase-encrypted file (Argon2id + ChaCha20-Poly1305)
- [ ] **SSH agent** (1Password, Secretive, gpg-agent): SSHSIG signatures with namespace `fidroh`
- [ ] `fidroh devices` shows each device's kind
- [ ] Server policy: `--allow-kinds`, `--allowed-algs`
- [ ] Hybrid **Ed25519 + ML-DSA-65** software key (both signatures required)
- [ ] Clear docs on what a software key gives up compared with hardware

## 0.3.0: Named routes

- [ ] `--upstream web=…,ssh=…,llm=…` and `--map`
- [ ] `fidroh pipe` for SSH `ProxyCommand` and other stdin/stdout programs
- [ ] Typed errors through the CLI
- [ ] Optional session reuse (ALPN `fidroh/2`)

## Later

- **Attestation**: verify authenticator attestation, then add `--require-hardware`
- **Post-quantum endpoint ids**: waiting on iroh. fidroh currently assumes 32-byte ids (see CRYPTO.md)
- **Post-quantum FIDO2**: waiting on hardware vendors
- **Platform passkeys**: Windows Hello / 1Password on Windows through `webauthn.dll`
- **hmac-secret**: derive the identity from the security key
- **Windows client**
- **Testing and review**:
  - fuzz `read_msg`
  - a protocol review by a second set of eyes
- **Distribution**: publish on crates.io
- **Test Deployment**:
  - homelab k3s
