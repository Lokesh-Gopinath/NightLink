# Identity and contacts

## Identity

NightLink creates an Ed25519 identity. The NL-ID is a short fingerprint derived
from the public key; the display name is not embedded in or encrypted into the
NL-ID. The running app publishes a signed identity card over its Tor hidden
service. This binds the display name to the public key and lets a person verify
the identity before saving it.

The display name chosen during first run is the advertised name. If it is
changed with `set-display-name`, the running app updates its signed identity
card.

## Add a contact by Tor address

Ask the person for their Tor onion address, then run:

```text
contact add <tor-address>
```

Example:

```text
contact add abcdef0123456789.onion:4444
```

The contact must be online and reachable through Tor. NightLink requests the
signed identity card, verifies that its public key matches its NL-ID and that
the signature is valid, then saves the advertised display name as the alias.
Port `4444` is assumed when the address has no explicit port.

Use `contact list` to review saved contacts. `contact delete <alias>` removes a
contact. The legacy `contact-add <nl-id> <alias> <tor-address>` command remains
available for manual migration, but it does not perform signed display-name
discovery.
