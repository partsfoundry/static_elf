# Building, testing and proving

Install Rust with [rustup](https://rustup.rs) if you have none. `cargo build` needs only a Rust
toolchain at the minimum version below. `cargo test` and `cargo run --example` also need a C linker
to link their binaries: on Ubuntu, `sudo apt install build-essential`. `cargo test` runs the unit
tests, which forge hostile files by hand, the documentation examples and a test that the seeds in
`tests/fixtures/` still parse. On any architecture but `aarch64`, `riscv64` and `x86_64`,
`cargo test` leaves the unit tests out. The crate is `no_std`, so it builds for the bare-metal
targets:

```sh
rustup target add aarch64-unknown-none-softfloat riscv64imac-unknown-none-elf x86_64-unknown-none
cargo build --lib --target aarch64-unknown-none-softfloat
cargo build --lib --target riscv64imac-unknown-none-elf
cargo build --lib --target x86_64-unknown-none
```

`cargo kani` runs the nineteen harnesses after the install described in the README's
[proof section](../README.md#what-is-proven). Most finish in seconds; in one run
`note::verification::note_segments_from_a_head_never_panic` took
4 minutes 28 seconds, and in another it took 162 seconds.
`note::verification::a_note_segment_is_read_inside_itself` took 56 seconds and
`verification::a_page_rounded_end_that_passes_is_exact` took 33 seconds, so the whole run takes a
few minutes. Kani runs harnesses in parallel only with both flags, `cargo kani -j 3
--output-format=terse`, and refuses `-j` alone. A passing run ends:

```text
Complete - 19 successfully verified harnesses, 0 failures, 19 total.
```

Kani also warns `use of an unstable feature` and `Found the following unsupported constructs`
(`caller_location` and one foreign function). Neither is a failure: the run fails only when the
summary counts one.

To check the minimum Rust version, which `Cargo.toml` sets as `rust-version = "1.85"`, run
`rustup toolchain install 1.85`, then `cargo +1.85 build` and `cargo +1.85 test`.

