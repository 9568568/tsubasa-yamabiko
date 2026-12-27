// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Pure-Rust ISO/IEC 18004 QR Code encoder (Versions 1..=13, Byte mode, ECC Level M,
//! up to 331 bytes — matching upstream `yamabiko v313.05` `internal/qr/qr.go`).
//! Zero external or C dependencies so `x86_64-pc-windows-gnu` cross-compile stays clean.

/// Rendered boolean QR matrix (`true` = dark module).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    pub version: u8,
    pub size: usize,
    pub modules: Vec<bool>,
}

impl QrMatrix {
    /// Maximum UTF-8 byte payload supported by Version 13-M (`v313_mesh_spec.md` §1.3.3).
    pub const MAX_BYTES: usize = 331;

    #[inline]
    pub fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }

    /// Encodes `data` into the smallest QR Version 1..=13 (ECC Level M, Byte mode).
    pub fn encode(data: &[u8]) -> Result<Self, String> {
        if data.len() > Self::MAX_BYTES {
            return Err(format!(
                "QR payload too long ({} bytes > {} max for v13-M)",
                data.len(),
                Self::MAX_BYTES
            ));
        }

        // Choose smallest version whose Byte-mode Level-M capacity >= data.len().
        let ver_idx = VERSION_SPEC_M
            .iter()
            .position(|s| data.len() <= s.byte_capacity)
            .ok_or_else(|| "QR payload exceeds Version 13-M capacity".to_string())?;
        let version = (ver_idx + 1) as u8;
        let spec = &VERSION_SPEC_M[ver_idx];
        let size = 17 + 4 * (version as usize);

        // 1. Build data codeword bitstream (Byte mode indicator 0100, 8-bit or 16-bit char count).
        let mut bits = BitBuf::new();
        bits.push(0b0100, 4);
        let count_bits = if version <= 9 { 8 } else { 16 };
        bits.push(data.len() as u32, count_bits);
        for &b in data {
            bits.push(b as u32, 8);
        }
        let total_data_bits = spec.total_data_cw * 8;
        let rem = total_data_bits.saturating_sub(bits.len());
        bits.push(0, rem.min(4));
        while bits.len() % 8 != 0 {
            bits.push(0, 1);
        }
        let mut pad_idx = 0usize;
        const PAD_BYTES: [u8; 2] = [0xEC, 0x11];
        while bits.len() < total_data_bits {
            bits.push(PAD_BYTES[pad_idx & 1] as u32, 8);
            pad_idx += 1;
        }
        let data_cw = bits.into_bytes();

        // 2. Split into Reed-Solomon blocks & interleave data + ECC codewords.
        let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(spec.g1_blocks + spec.g2_blocks);
        let mut off = 0usize;
        for _ in 0..spec.g1_blocks {
            data_blocks.push(&data_cw[off..off + spec.g1_data_cw]);
            off += spec.g1_data_cw;
        }
        for _ in 0..spec.g2_blocks {
            data_blocks.push(&data_cw[off..off + spec.g2_data_cw]);
            off += spec.g2_data_cw;
        }
        debug_assert_eq!(off, data_cw.len());

        let rs_gen = rs_generator(spec.ecc_per_block);
        let ecc_blocks: Vec<Vec<u8>> = data_blocks
            .iter()
            .map(|blk| rs_remainder(blk, &rs_gen))
            .collect();

        let max_data_len = spec.g1_data_cw.max(spec.g2_data_cw);
        let mut final_cw = Vec::with_capacity(
            spec.total_data_cw + (spec.g1_blocks + spec.g2_blocks) * spec.ecc_per_block,
        );
        for i in 0..max_data_len {
            for blk in &data_blocks {
                if i < blk.len() {
                    final_cw.push(blk[i]);
                }
            }
        }
        for i in 0..spec.ecc_per_block {
            for blk in &ecc_blocks {
                final_cw.push(blk[i]);
            }
        }

        // 3. Draw function patterns & reserve format/version areas.
        let mut base = vec![false; size * size];
        let mut is_func = vec![false; size * size];
        draw_function_patterns(version, size, &mut base, &mut is_func);

        // 4. Place data + ECC bits in standard 2-column upward/downward zigzag.
        place_codewords(size, &final_cw, &is_func, &mut base);

        // 5. Evaluate all 8 masks and pick the lowest ISO penalty score.
        let mut best_modules = Vec::new();
        let mut best_penalty = u32::MAX;
        for mask in 0u8..8 {
            let mut candidate = base.clone();
            apply_mask(size, mask, &is_func, &mut candidate);
            draw_format_bits(size, mask, &mut candidate);
            let penalty = penalty_score(size, &candidate);
            if penalty < best_penalty {
                best_penalty = penalty;
                best_modules = candidate;
            }
        }

        Ok(Self {
            version,
            size,
            modules: best_modules,
        })
    }
}

struct VersionSpec {
    byte_capacity: usize,
    total_data_cw: usize,
    ecc_per_block: usize,
    g1_blocks: usize,
    g1_data_cw: usize,
    g2_blocks: usize,
    g2_data_cw: usize,
}

/// ISO/IEC 18004 Table 7 & Table 9 for Versions 1..=13 at ECC Level M.
const VERSION_SPEC_M: [VersionSpec; 13] = [
    // v1: 16 data cw, 1 blk x 16, 10 ecc -> byte cap 14
    VersionSpec { byte_capacity: 14, total_data_cw: 16, ecc_per_block: 10, g1_blocks: 1, g1_data_cw: 16, g2_blocks: 0, g2_data_cw: 0 },
    // v2: 28 data cw, 1 blk x 28, 16 ecc -> byte cap 26
    VersionSpec { byte_capacity: 26, total_data_cw: 28, ecc_per_block: 16, g1_blocks: 1, g1_data_cw: 28, g2_blocks: 0, g2_data_cw: 0 },
    // v3: 44 data cw, 1 blk x 44, 26 ecc -> byte cap 42
    VersionSpec { byte_capacity: 42, total_data_cw: 44, ecc_per_block: 26, g1_blocks: 1, g1_data_cw: 44, g2_blocks: 0, g2_data_cw: 0 },
    // v4: 64 data cw, 2 blk x 32, 18 ecc -> byte cap 62
    VersionSpec { byte_capacity: 62, total_data_cw: 64, ecc_per_block: 18, g1_blocks: 2, g1_data_cw: 32, g2_blocks: 0, g2_data_cw: 0 },
    // v5: 86 data cw, 2 blk x 43, 24 ecc -> byte cap 84
    VersionSpec { byte_capacity: 84, total_data_cw: 86, ecc_per_block: 24, g1_blocks: 2, g1_data_cw: 43, g2_blocks: 0, g2_data_cw: 0 },
    // v6: 108 data cw, 4 blk x 27, 16 ecc -> byte cap 106
    VersionSpec { byte_capacity: 106, total_data_cw: 108, ecc_per_block: 16, g1_blocks: 4, g1_data_cw: 27, g2_blocks: 0, g2_data_cw: 0 },
    // v7: 124 data cw, 4 blk x 31, 18 ecc -> byte cap 122
    VersionSpec { byte_capacity: 122, total_data_cw: 124, ecc_per_block: 18, g1_blocks: 4, g1_data_cw: 31, g2_blocks: 0, g2_data_cw: 0 },
    // v8: 154 data cw, 2x38 + 2x39, 22 ecc -> byte cap 152
    VersionSpec { byte_capacity: 152, total_data_cw: 154, ecc_per_block: 22, g1_blocks: 2, g1_data_cw: 38, g2_blocks: 2, g2_data_cw: 39 },
    // v9: 182 data cw, 3x36 + 2x37, 22 ecc -> byte cap 180
    VersionSpec { byte_capacity: 180, total_data_cw: 182, ecc_per_block: 22, g1_blocks: 3, g1_data_cw: 36, g2_blocks: 2, g2_data_cw: 37 },
    // v10: 216 data cw, 4x43 + 1x44, 26 ecc -> byte cap 213 (16-bit len)
    VersionSpec { byte_capacity: 213, total_data_cw: 216, ecc_per_block: 26, g1_blocks: 4, g1_data_cw: 43, g2_blocks: 1, g2_data_cw: 44 },
    // v11: 254 data cw, 1x50 + 4x51, 30 ecc -> byte cap 251
    VersionSpec { byte_capacity: 251, total_data_cw: 254, ecc_per_block: 30, g1_blocks: 1, g1_data_cw: 50, g2_blocks: 4, g2_data_cw: 51 },
    // v12: 290 data cw, 6x36 + 2x37, 22 ecc -> byte cap 287
    VersionSpec { byte_capacity: 287, total_data_cw: 290, ecc_per_block: 22, g1_blocks: 6, g1_data_cw: 36, g2_blocks: 2, g2_data_cw: 37 },
    // v13: 334 data cw, 8x37 + 1x38, 22 ecc -> byte cap 331
    VersionSpec { byte_capacity: 331, total_data_cw: 334, ecc_per_block: 22, g1_blocks: 8, g1_data_cw: 37, g2_blocks: 1, g2_data_cw: 38 },
];

struct BitBuf {
    bytes: Vec<u8>,
    bit_len: usize,
}

impl BitBuf {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            bit_len: 0,
        }
    }

    fn len(&self) -> usize {
        self.bit_len
    }

    fn push(&mut self, val: u32, count: usize) {
        for i in (0..count).rev() {
            let bit = ((val >> i) & 1) as u8;
            if self.bit_len % 8 == 0 {
                self.bytes.push(0);
            }
            let idx = self.bit_len / 8;
            let shift = 7 - (self.bit_len % 8);
            self.bytes[idx] |= bit << shift;
            self.bit_len += 1;
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

fn gf_mul(mut x: u8, mut y: u8) -> u8 {
    let mut z = 0u8;
    for _ in 0..8 {
        if (y & 1) != 0 {
            z ^= x;
        }
        let hi = (x & 0x80) != 0;
        x <<= 1;
        if hi {
            x ^= 0x1D; // GF(2^8) primitive polynomial 0x11D
        }
        y >>= 1;
    }
    z
}

fn rs_generator(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 0x02);
    }
    poly
}

fn rs_remainder(data: &[u8], gen: &[u8]) -> Vec<u8> {
    let mut rem = vec![0u8; gen.len()];
    for &b in data {
        let factor = b ^ rem[0];
        rem.rotate_left(1);
        let last = rem.len() - 1;
        rem[last] = 0;
        for (r, &g) in rem.iter_mut().zip(gen.iter()) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

fn set_func(size: usize, x: usize, y: usize, dark: bool, mods: &mut [bool], func: &mut [bool]) {
    mods[y * size + x] = dark;
    func[y * size + x] = true;
}

fn draw_finder(size: usize, cx: isize, cy: isize, mods: &mut [bool], func: &mut [bool]) {
    for dy in -4..=4 {
        for dx in -4..=4 {
            let x = cx + dx;
            let y = cy + dy;
            if x >= 0 && y >= 0 && (x as usize) < size && (y as usize) < size {
                let d = dx.abs().max(dy.abs());
                let dark = d != 2 && d != 4;
                set_func(size, x as usize, y as usize, dark, mods, func);
            }
        }
    }
}

fn draw_alignment(size: usize, cx: usize, cy: usize, mods: &mut [bool], func: &mut [bool]) {
    for dy in -2isize..=2 {
        for dx in -2isize..=2 {
            let d = dx.abs().max(dy.abs());
            let dark = d != 1;
            set_func(
                size,
                (cx as isize + dx) as usize,
                (cy as isize + dy) as usize,
                dark,
                mods,
                func,
            );
        }
    }
}

fn alignment_centers(version: u8) -> &'static [usize] {
    match version {
        1 => &[],
        2 => &[6, 18],
        3 => &[6, 22],
        4 => &[6, 26],
        5 => &[6, 30],
        6 => &[6, 34],
        7 => &[6, 22, 38],
        8 => &[6, 24, 42],
        9 => &[6, 26, 46],
        10 => &[6, 28, 50],
        11 => &[6, 30, 54],
        12 => &[6, 32, 58],
        13 => &[6, 34, 62],
        _ => &[],
    }
}

fn draw_function_patterns(version: u8, size: usize, mods: &mut [bool], func: &mut [bool]) {
    // Timing patterns
    for i in 0..size {
        set_func(size, 6, i, i % 2 == 0, mods, func);
        set_func(size, i, 6, i % 2 == 0, mods, func);
    }

    // 3 Finder patterns + separators
    draw_finder(size, 3, 3, mods, func);
    draw_finder(size, (size - 4) as isize, 3, mods, func);
    draw_finder(size, 3, (size - 4) as isize, mods, func);

    // Alignment patterns
    let centers = alignment_centers(version);
    for (i, &cy) in centers.iter().enumerate() {
        for (j, &cx) in centers.iter().enumerate() {
            let is_corner = (i == 0 && j == 0)
                || (i == 0 && j == centers.len() - 1)
                || (i == centers.len() - 1 && j == 0);
            if !is_corner {
                draw_alignment(size, cx, cy, mods, func);
            }
        }
    }

    // Reserve format information cells (written after mask selection)
    for i in 0..=5 {
        set_func(size, 8, i, false, mods, func);
    }
    set_func(size, 8, 7, false, mods, func);
    set_func(size, 8, 8, false, mods, func);
    set_func(size, 7, 8, false, mods, func);
    for i in 9..15 {
        set_func(size, 14 - i, 8, false, mods, func);
    }
    for i in 0..8 {
        set_func(size, size - 1 - i, 8, false, mods, func);
    }
    for i in 8..15 {
        set_func(size, 8, size - 15 + i, false, mods, func);
    }
    // Fixed dark module
    set_func(size, 8, size - 8, true, mods, func);

    // Version information blocks (Versions 7..=13)
    if version >= 7 {
        let mut rem = version as u32;
        for _ in 0..12 {
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        }
        let bits = ((version as u32) << 12) | rem;
        for i in 0..18 {
            let dark = ((bits >> i) & 1) != 0;
            let a = size - 11 + (i % 3);
            let b = i / 3;
            set_func(size, a, b, dark, mods, func);
            set_func(size, b, a, dark, mods, func);
        }
    }
}

fn draw_format_bits(size: usize, mask: u8, mods: &mut [bool]) {
    // ECC Level M format indicator = 0b00
    let data = mask as u32;
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    let bits = ((data << 10) | rem) ^ 0x5412;

    for i in 0..=5 {
        mods[i * size + 8] = ((bits >> i) & 1) != 0;
    }
    mods[7 * size + 8] = ((bits >> 6) & 1) != 0;
    mods[8 * size + 8] = ((bits >> 7) & 1) != 0;
    mods[8 * size + 7] = ((bits >> 8) & 1) != 0;
    for i in 9..15 {
        mods[8 * size + (14 - i)] = ((bits >> i) & 1) != 0;
    }
    for i in 0..8 {
        mods[8 * size + (size - 1 - i)] = ((bits >> i) & 1) != 0;
    }
    for i in 8..15 {
        mods[(size - 15 + i) * size + 8] = ((bits >> i) & 1) != 0;
    }
    mods[(size - 8) * size + 8] = true;
}

fn place_codewords(size: usize, cw: &[u8], is_func: &[bool], mods: &mut [bool]) {
    let mut bit_idx = 0usize;
    let total_bits = cw.len() * 8;
    let mut right = (size as isize) - 1;
    let mut upward = true;
    while right >= 1 {
        if right == 6 {
            right = 5;
        }
        for step in 0..size {
            let y = if upward { size - 1 - step } else { step };
            for dx in 0..2 {
                let x = (right - dx) as usize;
                if !is_func[y * size + x] {
                    let dark = if bit_idx < total_bits {
                        ((cw[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1) != 0
                    } else {
                        false
                    };
                    mods[y * size + x] = dark;
                    bit_idx += 1;
                }
            }
        }
        right -= 2;
        upward = !upward;
    }
}

fn apply_mask(size: usize, mask: u8, is_func: &[bool], mods: &mut [bool]) {
    for y in 0..size {
        for x in 0..size {
            if is_func[y * size + x] {
                continue;
            }
            let invert = match mask {
                0 => (x + y) % 2 == 0,
                1 => y % 2 == 0,
                2 => x % 3 == 0,
                3 => (x + y) % 3 == 0,
                4 => (x / 3 + y / 2) % 2 == 0,
                5 => (x * y) % 2 + (x * y) % 3 == 0,
                6 => ((x * y) % 2 + (x * y) % 3) % 2 == 0,
                7 => ((x + y) % 2 + (x * y) % 3) % 2 == 0,
                _ => false,
            };
            if invert {
                mods[y * size + x] ^= true;
            }
        }
    }
}

fn penalty_score(size: usize, mods: &[bool]) -> u32 {
    let mut score = 0u32;

    // Rule 1: adjacent runs >= 5 in rows and columns
    for y in 0..size {
        let mut run_col = mods[y * size];
        let mut run_len = 1u32;
        for x in 1..size {
            let c = mods[y * size + x];
            if c == run_col {
                run_len += 1;
                if run_len == 5 {
                    score += 3;
                } else if run_len > 5 {
                    score += 1;
                }
            } else {
                run_col = c;
                run_len = 1;
            }
        }
    }
    for x in 0..size {
        let mut run_col = mods[x];
        let mut run_len = 1u32;
        for y in 1..size {
            let c = mods[y * size + x];
            if c == run_col {
                run_len += 1;
                if run_len == 5 {
                    score += 3;
                } else if run_len > 5 {
                    score += 1;
                }
            } else {
                run_col = c;
                run_len = 1;
            }
        }
    }

    // Rule 2: 2x2 uniform blocks
    for y in 0..size - 1 {
        for x in 0..size - 1 {
            let c = mods[y * size + x];
            if mods[y * size + x + 1] == c
                && mods[(y + 1) * size + x] == c
                && mods[(y + 1) * size + x + 1] == c
            {
                score += 3;
            }
        }
    }

    // Rule 3: finder-like 1:1:3:1:1 patterns with 4 light modules on either side
    const P1: [bool; 11] = [true, false, true, true, true, false, true, false, false, false, false];
    const P2: [bool; 11] = [false, false, false, false, true, false, true, true, true, false, true];
    for y in 0..size {
        for x in 0..=size.saturating_sub(11) {
            let row = &mods[y * size + x..y * size + x + 11];
            if row == P1 || row == P2 {
                score += 40;
            }
        }
    }
    for x in 0..size {
        for y in 0..=size.saturating_sub(11) {
            let mut m1 = true;
            let mut m2 = true;
            for k in 0..11 {
                let c = mods[(y + k) * size + x];
                if c != P1[k] {
                    m1 = false;
                }
                if c != P2[k] {
                    m2 = false;
                }
            }
            if m1 || m2 {
                score += 40;
            }
        }
    }

    // Rule 4: dark module balance
    let dark = mods.iter().filter(|&&b| b).count();
    let total = size * size;
    let k = ((dark as isize * 20 - total as isize * 10).abs() as usize) / total;
    score += (k as u32) * 10;

    score
}
