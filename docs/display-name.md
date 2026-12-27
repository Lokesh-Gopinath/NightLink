# Display name

The name entered on first run is shared as part of the signed identity card.
Change it with:

```text
set-display-name <new-name>
```

The running app immediately advertises the updated name. Contacts refresh the
verified alias by running `contact add <tor-address>` again.
