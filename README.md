# NightLink

## What NightLink is

NightLink is a Tor-only, end-to-end encrypted peer-to-peer chat application.
It supports direct chats, group conversations, and encrypted file transfers.
The command-line app is named `nite-CLi.exe`.

## How to use

Install and start NightLink, then share your Tor onion address with a contact.
Add them with `contact add <tor-address>`; NightLink verifies their signed
identity and uses their display name as the contact alias. Use `ping <alias>`
to start a chat.

Feature guides:

- [Installation and first run](docs/installation.md)
- [Identity and contacts](docs/identity-and-contacts.md)
- [Direct messaging](docs/messaging.md)
- [Group chats](docs/group-chat.md)
- [File transfers](docs/file-transfer.md)
- [Tor networking](docs/tor-networking.md)
- [Display names](docs/display-name.md)
- [Themes](docs/themes.md)
- [Downloads](docs/downloads.md)
- [Security and privacy](docs/security.md)
- [Debug logging](docs/debugging.md)
- [Troubleshooting](docs/troubleshooting.md)

## Contribution rules

- Keep changes focused and explain user-visible behavior changes.
- Add or update tests for behavior changes; run `cargo test --all-targets`.
- Run `cargo fmt --all` and review the resulting diff before submitting.
- Do not commit credentials, private keys, or personal configuration files.
- Open a pull request describing the change and its validation.
- See [development and testing](docs/development.md) before submitting.

## License

NightLink is distributed under the [MIT License](LICENSE).
