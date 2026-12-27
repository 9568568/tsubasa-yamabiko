// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Mesh cryptographic identities, network owner root key, node keypair derivation,
//! and pairwise PSK derivation (`third_party/tsubasa/mesh/{owner,identity}.go`).

use crate::crypto::{
    mesh_derive_node_keys, mesh_ed25519_sign, mesh_ed25519_verify, mesh_node_id, mesh_pairwise_psk,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

pub const NET_LINE_PREFIX: &str = "tsubasa-net:";
pub const OWNER_LINE_PREFIX: &str = "tsubasa-owner:";
pub const INVITE_LINE_PREFIX: &str = "tsubasa-join:";
pub const SHARE_LINE_PREFIX: &str = "tsubasa-share:";
pub const CERT_LINE_PREFIX: &str = "tsubasa-cert:";

/// 8-byte node identifier: `SHA-256(ed25519_pub)[..8]`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NodeId(pub [u8; 8]);

impl NodeId {
    /// Owner root sentinel (`Cert.By == NodeId::ZERO`).
    pub const ZERO: Self = Self([0u8; 8]);
    /// Synthetic signer slot denoting a node's self-signed `Record` in map lists/digests.
    pub const OF_RECORD: Self = Self([0xFF; 8]);

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    #[inline]
    pub const fn is_zero(&self) -> bool {
        u64::from_be_bytes(self.0) == 0
    }

    pub fn to_hex(self) -> String {
        let mut s = String::with_capacity(16);
        for b in self.0 {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    pub fn from_hex(s: &str) -> Result<Self, MeshError> {
        let s = s.trim();
        if s.len() != 16 {
            return Err(MeshError::InvalidInput(format!("invalid node id: {s}")));
        }
        let mut out = [0u8; 8];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
                .map_err(|_| MeshError::InvalidInput(format!("invalid node id hex: {s}")))?;
        }
        Ok(Self(out))
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({})", self)
    }
}

impl FromStr for NodeId {
    type Err = MeshError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for NodeId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for NodeId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Errors returned by pure Mesh state, crypto, wire, and directory operations.
#[derive(Debug, Clone, thiserror::Error)]
pub enum MeshError {
    #[error("mesh: cut short")]
    CutShort,
    #[error("mesh: {0}")]
    InvalidInput(String),
    #[error("mesh: signature verification failed: {0}")]
    BadSignature(String),
    #[error("mesh: permission denied: {0}")]
    Denied(String),
    #[error("mesh: this machine is in no network")]
    NoNetwork,
    #[error("mesh: no machine of the network can be reached from outside")]
    NobodyReachable,
    #[error("mesh: another machine of the network has this name")]
    DuplicateName,
    #[error("mesh: that is no word of the node's")]
    NoWhereabouts,
    #[error("mesh: io error: {0}")]
    Io(String),
}

pub(crate) fn encode_line(prefix: &str, bytes: &[u8]) -> String {
    let mut s = String::with_capacity(prefix.len() + (bytes.len() * 4).div_ceil(3));
    s.push_str(prefix);
    URL_SAFE_NO_PAD.encode_string(bytes, &mut s);
    s
}

pub(crate) fn decode_line(prefix: &str, s: &str) -> Result<Vec<u8>, MeshError> {
    let trimmed = s.trim();
    let rest = trimmed
        .strip_prefix(prefix)
        .ok_or_else(|| MeshError::InvalidInput(format!("expected prefix {prefix:?}")))?;
    URL_SAFE_NO_PAD
        .decode(rest)
        .map_err(|e| MeshError::InvalidInput(format!("invalid base64url for {prefix}: {e}")))
}

/// Public identifier of a Mesh network: the 32-byte Ed25519 public key of its Owner.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Network {
    pub owner: [u8; 32],
}

impl Network {
    pub const fn new(owner: [u8; 32]) -> Self {
        Self { owner }
    }

    pub fn to_line(&self) -> String {
        encode_line(NET_LINE_PREFIX, &self.owner)
    }

    pub fn parse_line(s: &str) -> Result<Self, MeshError> {
        let raw = decode_line(NET_LINE_PREFIX, s)?;
        if raw.len() != 32 {
            return Err(MeshError::InvalidInput("network line is cut short".into()));
        }
        let mut owner = [0u8; 32];
        owner.copy_from_slice(&raw);
        Ok(Self { owner })
    }

    /// Constructs the domain-separated signed message `label || owner[32] || body`.
    pub fn over(&self, label: &str, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(label.len() + 32 + body.len());
        out.extend_from_slice(label.as_bytes());
        out.extend_from_slice(&self.owner);
        out.extend_from_slice(body);
        out
    }

    /// Verifies trailing 64-byte Ed25519 signature on `raw` under `pub_key`.
    pub fn signed(&self, label: &str, raw: &[u8], pub_key: &[u8; 32]) -> bool {
        if raw.len() < 64 {
            return false;
        }
        let split = raw.len() - 64;
        let body = &raw[..split];
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&raw[split..]);
        let msg = self.over(label, body);
        mesh_ed25519_verify(pub_key, &msg, &sig)
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_line())
    }
}

impl fmt::Debug for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Network({})", self.to_line())
    }
}

/// Root Ed25519 owner key of a Mesh network. Displayed once (`tsubasa-owner:...`) and never stored on disk.
#[derive(Clone)]
pub struct Owner {
    seed: [u8; 32],
    pub_key: [u8; 32],
}

impl Owner {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let sk = SigningKey::from_bytes(&seed);
        let pub_key = sk.verifying_key().to_bytes();
        Self { seed, pub_key }
    }

    #[inline]
    pub const fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    #[inline]
    pub const fn net(&self) -> Network {
        Network {
            owner: self.pub_key,
        }
    }

    pub fn sign_raw(&self, msg: &[u8]) -> [u8; 64] {
        mesh_ed25519_sign(&self.seed, msg)
    }

    pub fn to_line(&self) -> String {
        encode_line(OWNER_LINE_PREFIX, &self.seed)
    }

    pub fn parse_line(s: &str) -> Result<Self, MeshError> {
        let raw = decode_line(OWNER_LINE_PREFIX, s)?;
        if raw.len() != 32 {
            return Err(MeshError::InvalidInput("owner key is cut short".into()));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw);
        Ok(Self::from_seed(seed))
    }
}

impl fmt::Display for Owner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_line())
    }
}

impl fmt::Debug for Owner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Owner(net={})", self.net())
    }
}

/// Public key material of a Mesh node: Ed25519 signing pubkey + X25519 agreement pubkey.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MeshPublic {
    pub sign: [u8; 32],
    pub agree: [u8; 32],
}

impl MeshPublic {
    pub fn id(&self) -> NodeId {
        NodeId(mesh_node_id(&self.sign))
    }
}

impl fmt::Debug for MeshPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MeshPublic(id={})", self.id())
    }
}

/// Node private key material derived deterministically from a 32-byte random seed.
#[derive(Clone)]
pub struct NodeKey {
    seed: [u8; 32],
    sign_seed: [u8; 32],
    sign_pub: [u8; 32],
    agree_priv: [u8; 32],
    agree_pub: [u8; 32],
}

impl NodeKey {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let (sign_seed, sign_pub, agree_priv, agree_pub) = mesh_derive_node_keys(&seed);
        Self {
            seed,
            sign_seed,
            sign_pub,
            agree_priv,
            agree_pub,
        }
    }

    pub fn from_slice(seed: &[u8]) -> Result<Self, MeshError> {
        if seed.len() != 32 {
            return Err(MeshError::InvalidInput("a node's key is 32 bytes".into()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(seed);
        Ok(Self::from_seed(arr))
    }

    #[inline]
    pub const fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    #[inline]
    pub const fn sign_seed(&self) -> &[u8; 32] {
        &self.sign_seed
    }

    #[inline]
    pub const fn public(&self) -> MeshPublic {
        MeshPublic {
            sign: self.sign_pub,
            agree: self.agree_pub,
        }
    }

    #[inline]
    pub fn id(&self) -> NodeId {
        self.public().id()
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        mesh_ed25519_sign(&self.sign_seed, msg)
    }

    /// Pairwise 32-byte Tsubasa PSK shared symmetrically with `peer`.
    pub fn shared(&self, net: Network, peer: MeshPublic) -> [u8; 32] {
        self.shared_raw(net, peer.id(), &peer.agree)
    }

    /// Pairwise 32-byte Tsubasa PSK shared with a peer identified by `(peer_id, peer_agree)`.
    pub fn shared_raw(&self, net: Network, peer_id: NodeId, peer_agree: &[u8; 32]) -> [u8; 32] {
        mesh_pairwise_psk(&net.owner, self.id().0, &self.agree_priv, peer_id.0, peer_agree)
    }
}

impl fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeKey(id={})", self.id())
    }
}
