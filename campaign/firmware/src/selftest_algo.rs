// From glitchshield's campaign firmware (KarpelesLab, Apache-2.0), campaign/firmware/src/selftest_algo.rs: unchanged
// Deterministic integer workload used to validate the CPU simulators: the
// firmware runs it on the simulated CPU, the runner runs the very same
// source natively, and the emitted words must match. `no_std`, no
// dependencies, no `usize`-dependent result.

fn xorshift(state: &mut u32) -> u32 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    x
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[inline(never)]
fn fib(n: u32) -> u32 {
    if n < 2 {
        n
    } else {
        fib(n - 1).wrapping_add(fib(n - 2))
    }
}

#[inline(never)]
fn dispatch(op: u32, a: u32, b: u32) -> u32 {
    match op % 12 {
        0 => a.wrapping_add(b),
        1 => a.wrapping_sub(b),
        2 => a ^ b,
        3 => a | b,
        4 => a & b,
        5 => a << (b & 31),
        6 => a >> (b & 31),
        7 => ((a as i32) >> (b & 31)) as u32,
        8 => ((a as i32) < (b as i32)) as u32,
        9 => (a < b) as u32,
        10 => a.rotate_left(b & 31),
        _ => a.wrapping_mul(b),
    }
}

/// Run the workload, emitting result words through `out`.
pub fn run(seed: u32, mut out: impl FnMut(u32)) {
    let mut rng = seed | 1;

    // ALU, shifts, compares, through a jump table
    let mut acc = 0u32;
    for i in 0..600u32 {
        let a = xorshift(&mut rng);
        let b = xorshift(&mut rng);
        acc = acc.rotate_left(3) ^ dispatch(i ^ a, a, b);
    }
    out(acc);

    // multiply / divide / remainder, all signedness combinations
    let mut acc = 0u32;
    for _ in 0..300u32 {
        let a = xorshift(&mut rng);
        let mut b = xorshift(&mut rng);
        if b & 0x300 == 0 {
            b >>= 20; // some small divisors
        }
        let wide_uu = (a as u64) * (b as u64);
        let wide_ss = (a as i32 as i64) * (b as i32 as i64);
        let wide_su = (a as i32 as i64).wrapping_mul(b as u64 as i64);
        acc ^= (wide_uu >> 32) as u32;
        acc = acc.rotate_left(7) ^ (wide_ss >> 32) as u32;
        acc = acc.rotate_left(7) ^ (wide_su >> 32) as u32;
        acc = acc.wrapping_add(wide_uu as u32);
        if let (Some(quotient), Some(remainder)) = (a.checked_div(b), a.checked_rem(b)) {
            acc = acc.rotate_left(5) ^ quotient;
            acc = acc.rotate_left(5) ^ remainder;
            acc = acc.rotate_left(5) ^ (a as i32).wrapping_div(b as i32) as u32;
            acc = acc.rotate_left(5) ^ (a as i32).wrapping_rem(b as i32) as u32;
        }
    }
    out(acc);

    // 64-bit arithmetic (carry chains, wide shifts)
    let mut wide = 0x0123_4567_89AB_CDEFu64;
    for _ in 0..200u32 {
        let a = xorshift(&mut rng) as u64;
        let b = xorshift(&mut rng) as u64;
        wide = wide
            .wrapping_mul(6364136223846793005)
            .wrapping_add(a << 17 | b);
        wide ^= wide >> (b & 63);
        wide = wide.wrapping_sub(a.rotate_left((b & 31) as u32) << 3);
    }
    out(wide as u32);
    out((wide >> 32) as u32);

    // memory: byte / halfword / word accesses, signed and unsigned
    let mut bytes = [0u8; 96];
    for byte in bytes.iter_mut() {
        *byte = xorshift(&mut rng) as u8;
    }
    out(crc32(&bytes));
    let mut acc = 0u32;
    for chunk in bytes.as_chunks::<2>().0 {
        let half = u16::from_le_bytes(*chunk);
        acc = acc.rotate_left(1).wrapping_add(half as i16 as i32 as u32);
        acc ^= half as u32;
        acc = acc.wrapping_add(chunk[0] as i8 as i32 as u32);
    }
    out(acc);

    // insertion sort (data-dependent branches, signed compares)
    let mut values = [0i32; 40];
    for value in values.iter_mut() {
        *value = xorshift(&mut rng) as i32;
    }
    for i in 1..values.len() {
        let mut j = i;
        while j > 0 && values[j - 1] > values[j] {
            values.swap(j - 1, j);
            j -= 1;
        }
    }
    let mut acc = 0u32;
    for (i, value) in values.iter().enumerate() {
        acc = acc.rotate_left(9) ^ (*value as u32).wrapping_mul(i as u32 + 1);
    }
    out(acc);

    // calls and returns
    out(fib(15 + (seed & 3)));
}
