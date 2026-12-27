# Installation and first run

## Windows portable package

1. Extract the release ZIP to a folder.
2. Keep `nite-CLi.exe` and `tor.exe` together.
3. Run `nite-CLi.exe`. On first run, Tor bootstraps and NightLink asks for a
   passphrase and display name.
4. Keep NightLink running while you chat so its Tor hidden service is reachable.

NightLink stores its identity and contacts in the operating system's
application-data directory. Back up the configuration securely; it contains
encrypted private identity material.

## Build from source

Install the stable Rust toolchain and obtain the Tor expert bundle for your
platform. On Windows, place `tor.exe` at the repository root or in the
configured NightLink Tor data directory, then run:

```powershell
cargo build --release
cargo test --all-targets
```

The CLI executable is written to `target/release/nite-CLi.exe`.
