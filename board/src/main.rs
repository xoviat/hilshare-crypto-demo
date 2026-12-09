//! Your first check: fibonacci(10), timed on five boards. It's slow on purpose, so make it fast
//! (step 3 of "Start" in README.md), then swap in your own checks. README.md shows how to add a
//! library.

#![no_main]
#![no_std]

mod allocator;

use core::hint::black_box;

use libtock::console::Console;
use libtock::runtime::set_main;

use mcu_crypto_asm::mlkem768::{
    decapsulate, encapsulate, keygen, KYBER_POLYVECBYTES, PUBLICKEYBYTES,
};

set_main! {main}
// Keep this equal to `--stack` in build-tab.sh.
hilshare_run::stack_size! {0x8000}

fn ml_kem_768() -> bool {
    const H_OFFSET: usize = KYBER_POLYVECBYTES + PUBLICKEYBYTES;

    let d = [7u8; 32];
    let z = [9u8; 32];
    let dk = black_box(keygen(&black_box(d), &black_box(z)));
    let ek: [u8; PUBLICKEYBYTES] = dk[KYBER_POLYVECBYTES..H_OFFSET].try_into().unwrap();

    let m = [0x5Au8; 32];
    let (ct, ss1) = black_box(encapsulate(&black_box(ek), &black_box(m))).expect("valid key");
    let ss2 = black_box(decapsulate(&black_box(dk), &black_box(ct))).expect("valid key");

    if ss1 != ss2 {
        return false;
    }

    // A tampered ciphertext decapsulates to a different secret (implicit
    // rejection), not to an error.
    let mut bad = ct;
    bad[0] ^= 1;
    let ss3 = black_box(decapsulate(&dk, &bad)).expect("valid key");

    if ss1 == ss3 {
        return false;
    }

    true
}

fn main() {
    let Some(mut run) = hilshare_run::start!(Console::writer()) else {
        return;
    };
    run.check("ml_kem_768").expect(true, || ml_kem_768());
    run.finish();
}
