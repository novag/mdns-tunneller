pub mod config;
pub mod mdns;
pub mod tunnel;

use anyhow::{bail, Result};
use async_channel::Receiver;
use clap::Parser;
use pnet::datalink::{self, NetworkInterface};
use std::sync::Arc;
use tokio::{net::TcpListener, sync::Mutex};
use tokio::{
    net::TcpStream,
    sync::mpsc::{self, UnboundedReceiver},
};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tracing::{info, warn, Level};
use tunnel::TunnelPeer;

use crate::config::{default_services, normalize_service};

/// Forward selected mDNS services between two networks over a TCP connection.
///
/// One side runs `server`, the other `client`; once connected, both forward
/// queries and answers in both directions.
#[derive(Parser)]
#[clap(version)]
enum Args {
    /// Listen for the peer on ADDR (e.g. 0.0.0.0:5354)
    Server(Opts),
    /// Connect to the peer at ADDR, reconnecting if the connection drops
    Client(Opts),
}

#[derive(clap::Args)]
struct Opts {
    /// Address to listen on (server) or connect to (client), as host:port
    #[clap(short, long)]
    addr: String,
    /// Network interface to capture and send mDNS on, e.g. eth0
    #[clap(short, long)]
    interface: String,
    /// Service to forward, e.g. _matter._tcp.local; repeat for more.
    /// Defaults to the services Matter and Thread use.
    #[clap(short, long = "service", value_name = "SERVICE")]
    services: Vec<String>,
    /// Log every mDNS packet seen on the interface
    #[clap(short, long)]
    verbose: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let (is_client, opts) = match args {
        Args::Server(opts) => (false, opts),
        Args::Client(opts) => (true, opts),
    };
    let Opts {
        addr,
        interface: iface_name,
        services,
        verbose,
    } = opts;

    let max_level = if verbose { Level::DEBUG } else { Level::INFO };
    tracing_subscriber::fmt().with_max_level(max_level).init();
    let services = if services.is_empty() {
        default_services()
    } else {
        services.iter().map(|s| normalize_service(s)).collect()
    };
    info!(?is_client, ?addr, ?iface_name, ?services);

    let interfaces = datalink::interfaces();
    let interface: NetworkInterface = match interfaces.iter().find(|i| i.name == iface_name) {
        Some(iface) => iface.clone(),
        None => {
            let names: Vec<&str> = interfaces.iter().map(|i| i.name.as_str()).collect();
            bail!(
                "no network interface named {iface_name:?}; available: {}",
                names.join(", ")
            );
        }
    };

    let (channel_tx, channel_rx) = mpsc::unbounded_channel();
    let (mdns_sender, mut mdns_listener) = mdns::pair(&interface, channel_tx, services)?;

    let mdns_sender = Arc::new(Mutex::new(mdns_sender));
    let channel_rx = forward(channel_rx);

    if is_client {
        tokio::task::spawn_blocking(move || mdns_listener.listen());

        let mut backoff = 1u64;
        loop {
            match TcpStream::connect(&addr).await {
                Ok(tcp) => {
                    info!("connected");
                    backoff = 1;
                    let tunnel = TunnelPeer {
                        mdns_sender: mdns_sender.clone(),
                        channel_rx: channel_rx.clone(),
                        tcp: Framed::new(tcp, LengthDelimitedCodec::new()),
                        socket_addr: None,
                    };
                    tunnel.select_run().await;
                    warn!("disconnected from server, reconnecting...");
                }
                Err(e) => {
                    warn!(?e, backoff_secs = backoff, "failed to connect, retrying...");
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(backoff)).await;
            backoff = (backoff * 2).min(30);
        }
    } else {
        let listener = TcpListener::bind(&addr).await?;
        info!("start listening");

        tokio::task::spawn_blocking(move || mdns_listener.listen());

        while let Ok((con, addr)) = listener.accept().await {
            info!(?addr, "connected");

            let mdns_sender = mdns_sender.clone();
            let channel_rx = channel_rx.clone();

            tokio::spawn(async move {
                let tunnel = TunnelPeer {
                    mdns_sender,
                    channel_rx,
                    tcp: Framed::new(con, LengthDelimitedCodec::new()),
                    socket_addr: Some(addr),
                };
                tunnel.select_run().await;
            });
        }
    }

    Ok(())
}

fn forward(mut sc_rx: UnboundedReceiver<Vec<u8>>) -> Receiver<Vec<u8>> {
    let (tx, rx) = async_channel::unbounded();
    tokio::spawn(async move {
        while let Some(packet) = sc_rx.recv().await {
            if tx.send(packet).await.is_err() {
                break;
            }
        }
    });
    rx
}
