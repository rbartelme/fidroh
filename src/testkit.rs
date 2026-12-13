//! Test kit: a software stand-in for the security key, shared by every test module.
//! Only compiled for tests.

use sha2::{Digest, Sha256};

use crate::fido::{FLAG_UP, FLAG_UV, RP_ID, StoredCredential};
use crate::proto::{Alg, Assertion};

/// Builds auth_data and signs it exactly like a YubiKey would.
/// Each field can be changed to produce one specific kind of bad assertion.
pub struct SoftKey {
    pub alg: Alg,
    pub seed: u8, // different seed = different key pair
    pub flags: u8,
    pub counter: u32,
    pub rp_id: &'static str,
}

impl SoftKey {
    pub fn new(alg: Alg) -> Self {
        SoftKey {
            alg,
            seed: 7,
            flags: FLAG_UP | FLAG_UV,
            counter: 1,
            rp_id: RP_ID,
        }
    }

    /// The public key, in the same format the store will keep.
    pub fn public_key(&self) -> Vec<u8> {
        match self.alg {
            Alg::Es256 => es_key(self.seed)
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec(),
            Alg::EdDsa => ed_key(self.seed).verifying_key().to_bytes().to_vec(),
        }
    }

    /// What the server would have stored for this key.
    pub fn credential(&self, sign_count: u32) -> StoredCredential {
        StoredCredential {
            alg: self.alg,
            public_key: self.public_key(),
            sign_count,
        }
    }

    /// Signs `challenge` the way a real authenticator does.
    pub fn sign(&self, challenge: &[u8]) -> Assertion {
        let mut auth_data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        auth_data.push(self.flags);
        auth_data.extend_from_slice(&self.counter.to_be_bytes());

        let mut msg = auth_data.clone();
        msg.extend_from_slice(&Sha256::digest(challenge));

        let signature = match self.alg {
            Alg::Es256 => {
                let sig: p256::ecdsa::Signature =
                    p256::ecdsa::signature::Signer::sign(&es_key(self.seed), &msg);
                sig.to_der().as_bytes().to_vec()
            }
            Alg::EdDsa => ed25519_dalek::Signer::sign(&ed_key(self.seed), &msg)
                .to_bytes()
                .to_vec(),
        };
        Assertion {
            credential_id: vec![1, 2, 3],
            auth_data,
            signature,
        }
    }
}

// Fixed seeds instead of randomness: the same test always uses the same keys.
fn es_key(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_bytes(&[seed; 32].into()).unwrap()
}
fn ed_key(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}
