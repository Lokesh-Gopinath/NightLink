# Tor networking

NightLink uses Tor for outbound connections and exposes a Tor v3 hidden
service for incoming connections. It does not offer a direct-IP chat mode.

On startup, NightLink launches the bundled `tor.exe` (or the configured Tor
binary), waits for bootstrap, and stores the hidden-service address in the
local configuration. Share the onion address with contacts; keep NightLink
running while they connect.

The default hidden-service port is `4444`. `contact add` accepts a bare onion
address and assumes that port, or accepts an explicit port. Contact discovery
and chat both connect through the local Tor SOCKS proxy.
