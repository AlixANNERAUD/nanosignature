//! Program without the library: the start, the request, the buffer and the report.

#![no_std]
#![no_main]

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    nanosignature_measure::run(|_| Some([""; 3]))
}
