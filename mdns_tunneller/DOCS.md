# mDNS Tunneller

The app forwards Matter and Thread mDNS between Home Assistant's network and a network at another site, through a TCP connection over your VPN. Home Assistant's Matter server then finds the devices at the other site as if they were local.

One side runs as the **server**, the other as the **client**. The other side can be a router or Linux machine running `mdns-tunneller` (see the repository's README), or a second Home Assistant with this app.

## Before you start

- The two sites must already reach each other through the VPN, over IPv6 too. mDNS makes devices discoverable; it does not route traffic.
- For Matter over Thread, Home Assistant must have a route to the Thread network's OMR prefix via the border router at the other site.

## Options

| Option | Default | Meaning |
|---|---|---|
| `mode` | `server` | `server` waits for the other side to connect; `client` connects to it |
| `address` | `0.0.0.0:5354` | Server: address and port to listen on. Client: the server's address and port |
| `interface` | empty | LAN interface to capture and send mDNS on. Empty uses the interface with the default route, e.g. `end0` on a Raspberry Pi |
| `services` | `_matter._tcp`, `_matterc._udp`, `_meshcop._udp` | mDNS services to forward. `.local` is optional |
| `verbose` | `false` | Log every mDNS packet seen, not only the forwarded ones |

Both sides must forward the same services.

## Logs

The log shows each forwarded packet, in both directions:

- `tunnel: forwarding mDNS to peer` — seen on this LAN, sent through the tunnel.
- `tunnel: received mDNS from peer` and `local: sending mDNS to interface` — came from the other side, sent on this LAN.

## Permissions

The app uses the host network and the capabilities `NET_RAW` and `NET_ADMIN`: it captures mDNS frames on the LAN interface and sends the other side's packets with their original source address. That lowers the app's security rating.

## Security

The tunnel is plain, unauthenticated TCP. Anyone who can reach the server's port can read the forwarded mDNS and inject mDNS into your LAN. Use it only over a VPN or a trusted network, and never forward the port from the internet.
