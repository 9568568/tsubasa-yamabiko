// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! 1-RTT Post-Quantum handshake pieces (`fieldPiece = 0x05`) matching Go `crypto/pieces.go`.
//!
//! Splits ML-KEM-768 encapsulation key (`1184B`) and ciphertext (`1088B`) into `n` (`8..=10`)
//! systematic pieces followed by GF(256) repair pieces (`RepairSeed(0, which - n)` +
//! `gf_gen_coeffs_mixed`), fitting every handshake datagram inside `[128, 280]` bytes.

use crate::crypto::TsubasaCryptoError;
use crate::fec::{fec_rebuild, BlockRepair, FECBlock, FECEncoder, SYM_LEN_HDR};

pub const FIELD_PIECE: u8 = 5;
pub const PIECES_LEAST: usize = 8;
pub const PIECES_MOST: usize = 10;
pub const PIECES_MAX_N: usize = 2 * PIECES_MOST; // 20
pub const ANSWERED_FOR_SECS: i64 = 30;
pub const REPLAY_FOR_SECS: i64 = 240;

/// Produces systematic (`which < n`, len `each`) then GF(256) repair (`which >= n`, len `each + 2`)
/// pieces for a handshake KEM blob (`ek` or `ct`).
pub struct CutIn {
    n: usize,
    each: usize,
    sources: Vec<Vec<u8>>,
    block: FECBlock,
    next: usize,
}

impl CutIn {
    pub fn new(v: &[u8], n: usize) -> Self {
        assert!((1..=PIECES_MAX_N).contains(&n), "pieces: n out of range");
        let each = v.len().div_ceil(n);
        let mut padded = vec![0u8; n * each];
        padded[..v.len()].copy_from_slice(v);
        let mut sources = Vec::with_capacity(n);
        for i in 0..n {
            sources.push(padded[i * each..(i + 1) * each].to_vec());
        }
        let block = FECBlock::new(&sources);
        Self {
            n,
            each,
            sources,
            block,
            next: 0,
        }
    }

    #[inline]
    pub fn n(&self) -> usize {
        self.n
    }

    #[inline]
    pub fn each(&self) -> usize {
        self.each
    }

    /// Returns the next `(n, which, piece_bytes)` tuple, advancing `next`.
    /// - `which < n`: raw source slice (`len = each`, NO 2B length header).
    /// - `which >= n`: GF(256) repair over length-prefixed symbols (`len = each + 2`).
    pub fn next_piece(&mut self) -> (u8, u8, Vec<u8>) {
        let which = (self.next & 0xFF) as u8;
        self.next = self.next.wrapping_add(1);
        let w = which as usize;
        if w < self.n {
            (self.n as u8, which, self.sources[w].clone())
        } else {
            let (_, coded) = self.block.repair(w - self.n);
            (self.n as u8, which, coded)
        }
    }
}

/// Collects systematic & GF(256) repair pieces until the original `size`-byte blob can be rebuilt.
pub struct PieceCollector {
    size: usize,
    n: usize,
    each: usize,
    have: Vec<Option<Vec<u8>>>,
    have_count: usize,
    repairs: Vec<BlockRepair>,
    had: [u64; 4], // 256-bit dedup mask for `which: u8`
    done: bool,
}

impl PieceCollector {
    pub fn new(size: usize, n: usize) -> Result<Self, TsubasaCryptoError> {
        if n == 0 || n > PIECES_MAX_N {
            return Err(TsubasaCryptoError::MalformedHandshake);
        }
        let each = size.div_ceil(n);
        Ok(Self {
            size,
            n,
            each,
            have: vec![None; n],
            have_count: 0,
            repairs: Vec::new(),
            had: [0u64; 4],
            done: false,
        })
    }

    #[inline]
    pub fn n(&self) -> usize {
        self.n
    }

    #[inline]
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Records `which` as seen; returns `false` if already seen (replay).
    pub fn mark_seen(&mut self, which: u8) -> bool {
        let w = (which >> 6) as usize;
        let bit = 1u64 << (which & 63);
        if (self.had[w] & bit) != 0 {
            return false;
        }
        self.had[w] |= bit;
        true
    }

    /// Consumes one piece (`n`, `which`, `piece`).
    /// - Rejects duplicate `which` with `Err(TsubasaCryptoError::Replay)` when `strict_replay` is true.
    /// - Returns `Ok(Some(blob))` once `size` bytes are reconstructed; `Ok(None)` while more pieces are needed.
    pub fn take(
        &mut self,
        n: u8,
        which: u8,
        piece: &[u8],
        strict_replay: bool,
    ) -> Result<Option<Vec<u8>>, TsubasaCryptoError> {
        if (n as usize) != self.n {
            return Err(TsubasaCryptoError::MalformedHandshake);
        }
        let w = which as usize;
        let expected_len = if w < self.n {
            self.each
        } else {
            self.each + SYM_LEN_HDR
        };
        if piece.len() != expected_len {
            return Err(TsubasaCryptoError::MalformedHandshake);
        }
        if !self.mark_seen(which) {
            if strict_replay {
                return Err(TsubasaCryptoError::Replay);
            }
            return Ok(None);
        }
        if self.done {
            return Ok(None);
        }
        if w < self.n {
            if self.have[w].is_none() {
                self.have[w] = Some(piece.to_vec());
                self.have_count += 1;
            }
        } else {
            let seed = FECEncoder::repair_seed(0, w - self.n);
            self.repairs.push(BlockRepair {
                seed,
                coded: piece.to_vec(),
            });
        }
        Ok(self.try_whole())
    }

    fn try_whole(&mut self) -> Option<Vec<u8>> {
        if self.have_count == self.n {
            self.done = true;
            return Some(self.assemble());
        }
        if self.have_count + self.repairs.len() < self.n {
            return None;
        }
        let have_refs: Vec<Option<&[u8]>> = self
            .have
            .iter()
            .map(|opt| opt.as_deref())
            .collect();
        let rebuilt = fec_rebuild(&have_refs, &self.repairs, self.each + SYM_LEN_HDR)?;
        for (idx, data) in rebuilt {
            if idx < self.n && data.len() == self.each && self.have[idx].is_none() {
                self.have[idx] = Some(data);
                self.have_count += 1;
            }
        }
        if self.have_count == self.n {
            self.done = true;
            Some(self.assemble())
        } else {
            None
        }
    }

    fn assemble(&mut self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.n * self.each);
        for slot in &mut self.have {
            if let Some(s) = slot.take() {
                out.extend_from_slice(&s);
            }
        }
        self.repairs.clear();
        out.truncate(self.size);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fec::gf_gen_coeffs_mixed;

    #[test]
    fn pieces_go_v313_exact_vectors_and_repair_recovery() {
        // Spec §6 Vector 1: gen=0, r=0 and gen=0, r=1
        assert_eq!(FECEncoder::repair_seed(0, 0), 0x0000_0000);
        assert_eq!(
            gf_gen_coeffs_mixed(0x0000_0000, 10),
            vec![0xaf, 0xcd, 0x1d, 0x7b, 0x39, 0xa8, 0x20, 0xe2, 0xf4, 0x65]
        );
        assert_eq!(FECEncoder::repair_seed(0, 1), 0x34c2_cb2c);
        assert_eq!(
            gf_gen_coeffs_mixed(0x34c2_cb2c, 10),
            vec![0x4d, 0xb7, 0xe9, 0x2e, 0xee, 0xe6, 0x33, 0x97, 0x17, 0x7a]
        );

        // Split 1184B ML-KEM-768 ek into n=8..=10, lose 3 source pieces, rebuild from 3 repair pieces!
        let ek: Vec<u8> = (0..1184usize).map(|i| ((i * 53 + 11) & 0xFF) as u8).collect();
        for n in PIECES_LEAST..=PIECES_MOST {
            let mut cut = CutIn::new(&ek, n);
            let mut col = PieceCollector::new(ek.len(), n).unwrap();
            let mut pieces = Vec::new();
            for _ in 0..(n + 4) {
                pieces.push(cut.next_piece());
            }
            // Drop source pieces 0, 2, 5; feed remaining sources + repairs
            let mut rebuilt = None;
            for (pn, which, data) in pieces {
                if matches!(which, 0 | 2 | 5) {
                    continue;
                }
                if let Some(blob) = col.take(pn, which, &data, true).unwrap() {
                    rebuilt = Some(blob);
                    break;
                }
            }
            assert_eq!(rebuilt.as_deref(), Some(ek.as_slice()), "failed rebuild for n={n}");
        }
    }
}
