# Troubleshooting

## Tor does not start

- Keep `tor.exe` beside `nite-CLi.exe`, or place it in NightLink's Tor data
  directory.
- Allow Tor through the local firewall and wait for bootstrap to complete.
- Check that another application is not already using the required local Tor
  ports.

## Contact discovery fails

The contact must be online, running a version that supports signed identity
discovery, and reachable through its `.onion` address. Check the address and
try again. Older versions can be added with the legacy `contact-add` command.

## A group message is not delivered

Use `group members <id>` to check the roster and `group list` to confirm the
group ID. Both users must be viewing the group and have an open encrypted
session. Entering `group chat <id-or-name>` automatically connects to reachable
members already on the roster. Use `/ping <member-alias>` in the group view to
request a member to join; if no session is open, NightLink connects first and
sends the request once it opens. Messages are not queued for offline or
inactive members. A group ID by itself is not an invitation.

## A file path is rejected

Use `/file "C:\full\path\to\file with spaces.ext"` or paste the unquoted path.
Make sure the outer double quotes are paired and the file exists.

For a reproducible bug report, include the NightLink version, operating system,
the command used, and the error text. Never include a passphrase, private key,
or private configuration file.
