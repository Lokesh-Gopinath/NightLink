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

## Documentation website

The GitHub Pages site is generated from Markdown files under `docs/`. To build
it locally, install the site generator dependency and run:

```powershell
python -m pip install -r site/requirements.txt
python site/generate_site.py
```

The generated site is written to `site/build/`. The Pages workflow builds and
deploys it when changes are pushed or merged to `main`.
