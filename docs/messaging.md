# Direct messaging

Both people should save each other as contacts before starting a chat. This
lets NightLink verify the peer's public key against the NL-ID.

Start a chat from the main prompt:

```text
ping <contact-alias>
```

When a contact requests a connection, accept or reject it:

```text
accept <contact-alias>
reject <contact-alias>
```

Type messages normally after the encrypted session opens. Use `/exit` or
`/back` to return to the main prompt; the connection remains open. Use
`/chat <alias>` and `/group <id>` to switch between open peer and group
conversations.

Chats are direct over Tor. A peer must be online and reachable to establish a
new session.
