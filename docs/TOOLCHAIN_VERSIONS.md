# MALTRACE Toolchain Versions

## 1. Primary development environment

Operating System: Windows
Architecture: x86_64
Rust target: x86_64-pc-windows-msvc

| Tool | Version |
|---|---|
| Rust | 1.95.0 |
| Cargo | 1.95.0 |
| Python | 3.13.2 |
| pip | 26.3 |

## 2. Rust dependencies

- Dependencies are declared in rust-engine/Cargo.toml.
- Exact resolved versions are recorded in Cargo.lock.
- Cargo.lock is committed to version control.
- Use `cargo build --locked` and `cargo test --locked`.

## 3. Python dependencies

- Manifest: backend/requirements.txt
- Dependencies use exact version pins (`==`).
- Python version: 3.13.2
- Dependency validation: `pip check`
- Last validation: No broken requirements found.

## 4. Fuzzing environment

Operating System: Ubuntu on WSL2

| Tool | Version |
|---|---|
| Rust nightly | 1.103.0-nightly |
| Cargo-fuzz | 0.13.2 |
| LLVM | 23.1.8 |

Fuzzing framework: libFuzzer

Primary fuzz target:
`rust-engine/fuzz/fuzz_targets/fuzz_target_1.rs`

Fuzzing configuration:
- Stable Rust is used for normal development.
- Nightly Rust is used for fuzzing.
- Fuzz-generated corpus, binaries, artifacts and coverage reports
  are not committed.
- Curated synthetic seeds are retained in version control.

## 5. Reproducibility

Before submitting changes:

1. Run `cargo test --locked`.
2. Run `cargo build --locked`.
3. Run `pip check` inside the backend virtual environment.
4. Update this document when the development toolchain changes.