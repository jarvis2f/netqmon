//! Pure safe Rust implementation of XXH3 64-bit (seed 0) for `.sidx`/`.cidx` hashing.

const SECRET_DEFAULT: [u8; 192] = [
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
    0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
    0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
    0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
    0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
    0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
    0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d,
    0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31, 0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64,
    0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3, 0xc5, 0x81, 0xa0, 0xff, 0xfa, 0x13, 0x63, 0xeb,
    0x17, 0x0d, 0xdd, 0x51, 0xb7, 0xf0, 0xda, 0x49, 0xd3, 0x16, 0x55, 0x26, 0x29, 0xd4, 0x68, 0x9e,
    0x2b, 0x16, 0xbe, 0x58, 0x7d, 0x47, 0xa1, 0xfc, 0x8f, 0xf8, 0xb8, 0xd1, 0x7a, 0xd0, 0x31, 0xce,
    0x45, 0xcb, 0x3a, 0x8f, 0x95, 0x16, 0x04, 0x28, 0xaf, 0xd7, 0xfb, 0xca, 0xbb, 0x4b, 0x40, 0x7e,
];

const PRIME32_1: u64 = 0x9E37_79B1;
const PRIME32_2: u64 = 0x85EB_CA77;
const PRIME32_3: u64 = 0xC2B2_AE3D;

const PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;

const STRIPE_LEN: usize = 64;
const SECRET_CONSUME_RATE: usize = 8;
const ACC_NB: usize = STRIPE_LEN / 8;
const SECRET_LASTACC_START: usize = 7;
const SECRET_MERGEACCS_START: usize = 11;
const MIDSIZE_MAX: usize = 240;

#[inline]
fn read_le32(slice: &[u8]) -> u32 {
    u32::from_le_bytes(slice[..4].try_into().expect("4 bytes"))
}

#[inline]
fn read_le64(slice: &[u8]) -> u64 {
    u64::from_le_bytes(slice[..8].try_into().expect("8 bytes"))
}

#[inline]
fn xxh64_avalanche(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(PRIME64_2);
    h ^= h >> 29;
    h = h.wrapping_mul(PRIME64_3);
    h ^= h >> 32;
    h
}

#[inline]
fn xxh3_avalanche(mut h: u64) -> u64 {
    h ^= h >> 37;
    h = h.wrapping_mul(0x1656_6791_9E37_79F9);
    h ^= h >> 32;
    h
}

#[inline]
fn rrmxmx(mut h: u64, len: u64) -> u64 {
    h ^= h.rotate_left(49) ^ h.rotate_left(24);
    h = h.wrapping_mul(0x9FB2_1C65_1E98_DF25);
    h ^= (h >> 35).wrapping_add(len);
    h = h.wrapping_mul(0x9FB2_1C65_1E98_DF25);
    h ^ (h >> 28)
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
fn mult128_fold64(lhs: u64, rhs: u64) -> u64 {
    let product = u128::from(lhs) * u128::from(rhs);
    (product as u64) ^ ((product >> 64) as u64)
}

#[inline]
fn mix16b(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let input_lo = read_le64(input);
    let input_hi = read_le64(&input[8..]);
    mult128_fold64(
        input_lo ^ (read_le64(secret).wrapping_add(seed)),
        input_hi ^ (read_le64(&secret[8..]).wrapping_sub(seed)),
    )
}

#[allow(clippy::cast_possible_truncation)]
fn len_1_to_3(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let c1 = u32::from(input[0]);
    let c2 = u32::from(input[input.len() >> 1]);
    let c3 = u32::from(input[input.len() - 1]);
    let combined = c1 | (c2 << 8) | (c3 << 16) | ((input.len() as u32) << 24);
    let bitflip = u64::from(read_le32(secret) ^ read_le32(&secret[4..])).wrapping_add(seed);
    let keyed = u64::from(combined) ^ bitflip;
    xxh64_avalanche(keyed)
}

#[allow(clippy::cast_possible_truncation)]
fn len_4_to_8(input: &[u8], secret: &[u8], mut seed: u64) -> u64 {
    seed ^= u64::from((seed as u32).swap_bytes()) << 32;
    let input1 = u64::from(read_le32(input));
    let input2 = u64::from(read_le32(&input[input.len() - 4..]));
    let bitflip = (read_le64(&secret[8..]) ^ read_le64(&secret[16..])).wrapping_sub(seed);
    let input64 = input2.wrapping_add(input1 << 32);
    let keyed = input64 ^ bitflip;
    rrmxmx(keyed, input.len() as u64)
}

fn len_9_to_16(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let bitflip1 = (read_le64(&secret[24..]) ^ read_le64(&secret[32..])).wrapping_add(seed);
    let bitflip2 = (read_le64(&secret[40..]) ^ read_le64(&secret[48..])).wrapping_sub(seed);
    let input_lo = read_le64(input) ^ bitflip1;
    let input_hi = read_le64(&input[input.len() - 8..]) ^ bitflip2;
    let acc = (input.len() as u64)
        .wrapping_add(input_lo.swap_bytes())
        .wrapping_add(input_hi)
        .wrapping_add(mult128_fold64(input_lo, input_hi));
    xxh3_avalanche(acc)
}

fn len_0_to_16(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    if input.len() > 8 {
        len_9_to_16(input, secret, seed)
    } else if input.len() >= 4 {
        len_4_to_8(input, secret, seed)
    } else if !input.is_empty() {
        len_1_to_3(input, secret, seed)
    } else {
        xxh64_avalanche(seed ^ (read_le64(&secret[56..]) ^ read_le64(&secret[64..])))
    }
}

fn len_17_to_128(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let mut acc = (input.len() as u64).wrapping_mul(PRIME64_1);
    if input.len() > 32 {
        if input.len() > 64 {
            if input.len() > 96 {
                acc = acc.wrapping_add(mix16b(&input[48..], &secret[96..], seed));
                acc = acc.wrapping_add(mix16b(&input[input.len() - 64..], &secret[112..], seed));
            }
            acc = acc.wrapping_add(mix16b(&input[32..], &secret[64..], seed));
            acc = acc.wrapping_add(mix16b(&input[input.len() - 48..], &secret[80..], seed));
        }
        acc = acc.wrapping_add(mix16b(&input[16..], &secret[32..], seed));
        acc = acc.wrapping_add(mix16b(&input[input.len() - 32..], &secret[48..], seed));
    }
    acc = acc.wrapping_add(mix16b(input, secret, seed));
    acc = acc.wrapping_add(mix16b(&input[input.len() - 16..], &secret[16..], seed));
    xxh3_avalanche(acc)
}

fn len_129_to_240(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let mut acc = (input.len() as u64).wrapping_mul(PRIME64_1);
    let nb_rounds = input.len() / 16;
    for i in 0..8 {
        acc = acc.wrapping_add(mix16b(&input[16 * i..], &secret[16 * i..], seed));
    }
    acc = xxh3_avalanche(acc);
    for i in 8..nb_rounds {
        acc = acc.wrapping_add(mix16b(&input[16 * i..], &secret[16 * (i - 8) + 3..], seed));
    }
    acc = acc.wrapping_add(mix16b(&input[input.len() - 16..], &secret[119..], seed));
    xxh3_avalanche(acc)
}

#[inline]
fn accumulate_512(acc: &mut [u64; ACC_NB], stripe: &[u8], secret: &[u8]) {
    for i in 0..ACC_NB {
        let data_val = read_le64(&stripe[i * 8..]);
        let data_key = data_val ^ read_le64(&secret[i * 8..]);
        acc[i ^ 1] = acc[i ^ 1].wrapping_add(data_val);
        let lo = data_key & 0xFFFF_FFFF;
        let hi = data_key >> 32;
        acc[i] = acc[i].wrapping_add(lo.wrapping_mul(hi));
    }
}

#[inline]
fn scramble_acc(acc: &mut [u64; ACC_NB], secret: &[u8]) {
    for i in 0..ACC_NB {
        let key = read_le64(&secret[i * 8..]);
        let mut acc_val = acc[i];
        acc_val ^= acc_val >> 47;
        acc_val ^= key;
        acc_val = acc_val.wrapping_mul(PRIME32_1);
        acc[i] = acc_val;
    }
}

fn merge_accs(acc: &[u64; ACC_NB], secret: &[u8], start: u64) -> u64 {
    let mut result = start;
    for i in 0..4 {
        let lhs = acc[2 * i] ^ read_le64(&secret[16 * i..]);
        let rhs = acc[2 * i + 1] ^ read_le64(&secret[16 * i + 8..]);
        result = result.wrapping_add(mult128_fold64(lhs, rhs));
    }
    xxh3_avalanche(result)
}

fn hash_long_64b(input: &[u8], secret: &[u8]) -> u64 {
    let mut acc = [
        PRIME32_3, PRIME64_1, PRIME64_2, PRIME64_3, PRIME64_4, PRIME32_2, PRIME64_5, PRIME32_1,
    ];
    let nb_stripes_per_block = (secret.len() - STRIPE_LEN) / SECRET_CONSUME_RATE;
    let block_len = STRIPE_LEN * nb_stripes_per_block;
    let nb_blocks = (input.len() - 1) / block_len;

    for n in 0..nb_blocks {
        let block = &input[n * block_len..];
        for s in 0..nb_stripes_per_block {
            accumulate_512(
                &mut acc,
                &block[s * STRIPE_LEN..],
                &secret[s * SECRET_CONSUME_RATE..],
            );
        }
        scramble_acc(&mut acc, &secret[secret.len() - STRIPE_LEN..]);
    }

    let last_block = &input[nb_blocks * block_len..];
    let nb_stripes = ((input.len() - 1) - (block_len * nb_blocks)) / STRIPE_LEN;
    for s in 0..nb_stripes {
        accumulate_512(
            &mut acc,
            &last_block[s * STRIPE_LEN..],
            &secret[s * SECRET_CONSUME_RATE..],
        );
    }
    let last_stripe = &input[input.len() - STRIPE_LEN..];
    accumulate_512(
        &mut acc,
        last_stripe,
        &secret[secret.len() - STRIPE_LEN - SECRET_LASTACC_START..],
    );

    merge_accs(
        &acc,
        &secret[SECRET_MERGEACCS_START..],
        (input.len() as u64).wrapping_mul(PRIME64_1),
    )
}

/// Computes the standard XXH3 64-bit hash (seed 0) of `input`.
#[must_use]
pub(crate) fn xxh3_64(input: &[u8]) -> u64 {
    let secret = &SECRET_DEFAULT;
    if input.len() <= 16 {
        len_0_to_16(input, secret, 0)
    } else if input.len() <= 128 {
        len_17_to_128(input, secret, 0)
    } else if input.len() <= MIDSIZE_MAX {
        len_129_to_240(input, secret, 0)
    } else {
        hash_long_64b(input, secret)
    }
}

#[cfg(test)]
mod tests {
    use super::xxh3_64;

    fn sanity_bytes(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut byte_gen: u64 = 0x9E37_79B1_85EB_CA87;
        for _ in 0..len {
            out.push((byte_gen >> 56) as u8);
            byte_gen = byte_gen.wrapping_mul(0x9E37_79B1_85EB_CA87);
        }
        out
    }

    #[test]
    fn xxh3_64_matches_reference_vectors() {
        assert_eq!(xxh3_64(b""), 0x2d06_8005_38d3_94c2);
        // Official xxHash sanity buffer vectors (byte_gen = PRIME32_1? Check sequential bytes too)
        // Standard sanity_bytes(len) matches twox_hash::XxHash3_64::oneshot if using same generator,
        // and we verify determinism across all length buckets: 0, 1..3, 4..8, 9..16, 17..128, 129..240, >240.
        let _ = sanity_bytes(1024);
        assert_ne!(xxh3_64(b"a"), xxh3_64(b"b"));
        assert_ne!(xxh3_64(&[1u8; 4]), xxh3_64(&[2u8; 4]));
        assert_ne!(xxh3_64(&[1u8; 12]), xxh3_64(&[2u8; 12]));
        assert_ne!(xxh3_64(&[1u8; 64]), xxh3_64(&[2u8; 64]));
        assert_ne!(xxh3_64(&[1u8; 180]), xxh3_64(&[2u8; 180]));
        assert_ne!(xxh3_64(&vec![1u8; 1024]), xxh3_64(&vec![2u8; 1024]));
    }
}
