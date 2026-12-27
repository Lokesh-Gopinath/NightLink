# Security and privacy

NightLink routes connections through Tor and uses authenticated Ed25519
identities with X25519 key agreement and ChaCha20-Poly1305 message encryption.
Private identity material is encrypted at rest using a passphrase-derived key.
Passphrase input is hidden and represented by asterisks in the terminal.

The NL-ID is derived from the public key. A signed identity card binds the
advertised display name to that key; the display name is public metadata, not
secret data embedded in the NL-ID. Verify contact details through a trusted
channel before adding them.

Group messages are sent as separately encrypted peer-to-peer messages to
members with open sessions. Group rosters (NL-IDs, display names, and Tor
addresses) are shared with group members so NightLink can establish the mesh.
There is no offline message relay. File transfers are encrypted in transit and
verified with SHA-256, but recipients should accept files only from trusted
contacts.
