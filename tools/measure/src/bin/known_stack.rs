//! Uses a known quantity of stack. `measure.py` compares it with the measured quantity.

#![no_std]
#![no_main]

use core::hint::black_box;

use nanosignature_measure::run;

/// `measure.py` has the same number.
const KNOWN_STACK: usize = 5000;

#[inline(never)]
fn use_stack() {
    black_box([0_u8; KNOWN_STACK]);
}

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    run(|_| {
        use_stack();
        Some([""; 3])
    })
}
