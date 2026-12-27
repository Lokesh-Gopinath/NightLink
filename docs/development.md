# Development and testing

## Build

Use the stable Rust toolchain and run:

```powershell
cargo build --release
```

On Windows, the build embeds `assets/logo/NL-CLi.ico` and writes
`target/release/nite-CLi.exe`.

## Tests

```powershell
cargo test --all-targets
cargo fmt --all -- --check
```

Run focused tests with `cargo test <test-name>`. Update the relevant feature
guide when changing user-visible behavior.
