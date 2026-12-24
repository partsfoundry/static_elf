# Fuzz targets of `static_elf`

The targets use cargo-fuzz and need a nightly toolchain. From the repository root:

```sh
cargo install --locked cargo-fuzz
cargo +nightly fuzz list
cargo +nightly fuzz build
```

The weekly workflow runs every target for five minutes. To run one by hand, give libFuzzer a scratch directory first, so that what it finds does not land among the committed inputs:

```sh
mkdir -p "$TMPDIR/work"
cargo +nightly fuzz run <target> "$TMPDIR/work" corpus/<target>
```

Each `corpus/<target>` directory holds the inputs a run starts from. A crash input is not committed: it becomes a regression test in the crate, beside the code it broke.

`corpus/elf_parse` also holds copies of the three top-level inputs in `tests/fixtures/`, beside
the `position-independent` subdirectory, and one position-independent file from that subdirectory.

## `elf_parse`

"Run this binary" is something a user asks for by name, so this parse has the widest supply of
hostile inputs. The whole-parse totality proof failed on an O(n^2) overlap loop over up to 64
program headers, unrolled 64 deep against symbolic slice offsets. That is past what the solver can
do at a useful input size. The builds for the three machines differ only in the one `u16` the
machine check compares, so the paths past it are the same paths on every host.
