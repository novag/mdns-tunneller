# mDNS Tunneller

Forward selected mDNS services between two networks over a TCP connection, for example across a WireGuard VPN that does not carry multicast. The main use is **Matter**: Home Assistant (or another Matter controller) at one site finds and controls Matter and Matter-over-Thread devices at another site.

The repository is both a small Linux program and a **Home Assistant app**.

[![Open your Home Assistant instance and show the add app repository dialog with this repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fnovag%2Fmdns-tunneller)

```
 Site A                                          Site B
 Home Assistant                                  Matter devices, Thread border router
 └─ mDNS Tunneller app (server) ◄── TCP over VPN ──► mdns-tunneller (client) on a router or Linux box
      sends B's mDNS on A's LAN                       sends A's mDNS on B's LAN
```

## How it works

Each side captures mDNS packets on its LAN interface. Packets that ask about or announce one of the configured services travel through the tunnel, and the other side sends them on its own LAN with their **original source address**. Answers to unicast queries therefore go straight back through the VPN.

- By default it forwards `_matter._tcp` (commissioned Matter nodes), `_matterc._udp` (nodes ready for commissioning) and `_meshcop._udp` (Thread border routers). Any other service can be configured.
- When it forwards an SRV record, it also forwards the A/AAAA records of the host the record names, so the other side can resolve the address.
- Packets it injected itself are not sent back, so the two sides do not loop.
- IPv6 packets too large for the outgoing interface are fragmented.
- The client reconnects by itself when the connection drops.

There is no real difference between server and client once they are connected: both directions are forwarded. The server just waits for the connection.

## What it does not do

**mDNS only makes devices discoverable; it does not route.** The two sites must already reach each other's addresses through the VPN, including the IPv6 addresses the devices announce. For Matter over Thread, that means the Thread network's off-mesh-routable (OMR) prefix has to be routed from site A to the border router at site B.

## Home Assistant app

1. Click the button above, or add `https://github.com/novag/mdns-tunneller` under *Apps → ⋮ → Repositories*.
2. Install **mDNS Tunneller**. Home Assistant builds it on your machine; on a Raspberry Pi that takes a few minutes.
3. Configure it as the server (the default) or the client, and start it.

The app's *Documentation* tab describes the options. It runs on 64-bit Home Assistant OS and Supervised installations (aarch64, amd64).

## The other side

Any Linux machine on the other site's LAN can run the program: a router, a Raspberry Pi, or a second Home Assistant with this app.

```sh
cd mdns_tunneller
cargo build --release
sudo ./target/release/mdns-tunneller client --addr 192.0.2.10:5354 --interface eth0
```

It needs `CAP_NET_RAW` (and in practice root or `setcap cap_net_raw,cap_net_admin+ep`). Options:

| Option | Meaning |
|---|---|
| `server` / `client` | Wait for the peer, or connect to it |
| `-a, --addr` | Address to listen on (server) or connect to (client), as `host:port` |
| `-i, --interface` | LAN interface to capture and send mDNS on |
| `-s, --service` | Service to forward, e.g. `_matter._tcp`; repeat for more. Defaults to the three above |
| `-v, --verbose` | Log every mDNS packet seen, not only the forwarded ones |

Cross-compiling works with the usual Rust tooling, for example [`cross`](https://github.com/cross-rs/cross) with `--target aarch64-unknown-linux-musl`. It has also run on an OpenWrt router (mips_24kc), built with the OpenWrt SDK and a nightly toolchain (`-Zbuild-std`).

## What has been tested

Since March 2026: Home Assistant OS on a Raspberry Pi as the server, an OpenWrt router running an OpenThread border router as the client, connected by WireGuard. Home Assistant's Matter server finds and controls the Matter-over-Thread devices at the other site.

The Home Assistant app in this repository packages the same program; its configuration options are new.

## Security

The tunnel is **plain, unauthenticated TCP**. Anyone who can reach the server's port can read the forwarded mDNS traffic and inject mDNS packets into its LAN.

- Run it only inside a VPN or a trusted network. Never forward the port from the internet.
- On the server, listen on the VPN-facing address when the machine has one, or block the port for everyone but the peer.

## Credits

Based on [Spxg/mdns-tunneller](https://github.com/Spxg/mdns-tunneller). This fork adds the Matter and Thread defaults, sending with the original source address, SRV host tracking, IPv6 fragmentation, reconnects and the Home Assistant app.

MIT license.
