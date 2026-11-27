mod discovery;
mod protocol;
mod receive;
mod send;

use anyhow::{Result, anyhow, bail};
use clap::{Parser, Subcommand};
use protocol::DEFAULT_PORT;
use std::io::Write;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;

/// Fast, checksum-verified file transfer between computers on the same network.
#[derive(Parser)]
#[command(name = "transfer", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Wait for files from other computers
    #[command(visible_alias = "r", alias = "recv")]
    Receive {
        /// Folder to save received files into
        #[arg(short, long, default_value = ".")]
        dir: PathBuf,
        /// TCP port to listen on
        #[arg(short, long, default_value_t = DEFAULT_PORT)]
        port: u16,
        /// Accept every transfer without asking
        #[arg(short, long)]
        yes: bool,
        /// Replace existing files instead of saving as "name (1).ext"
        #[arg(long)]
        overwrite: bool,
    },
    /// Send files and/or folders
    #[command(visible_alias = "s")]
    Send {
        /// Files or folders to send
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Receiver address (IP or hostname, optionally :port). Auto-discovered if omitted.
        #[arg(short, long)]
        to: Option<String>,
    },
    /// List receivers on the local network
    #[command(visible_alias = "ls")]
    List,
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Receive {
            dir,
            port,
            yes,
            overwrite,
        } => receive::run(receive::Options {
            dir,
            port,
            yes,
            overwrite,
        }),
        Cmd::Send { paths, to } => {
            let (addr, label) = match to {
                Some(t) => (resolve(&t)?, t),
                None => pick_receiver()?,
            };
            send::run(&paths, addr, &label)
        }
        Cmd::List => {
            let peers = discovery::discover(Duration::from_millis(1500))?;
            if peers.is_empty() {
                println!("No receivers found.");
            }
            for p in peers {
                println!("{:<24} {}", p.name, p.addr);
            }
            Ok(())
        }
    }
}

fn resolve(target: &str) -> Result<SocketAddr> {
    if let Ok(a) = target.parse::<SocketAddr>() {
        return Ok(a);
    }
    let with_port = if target
        .rsplit_once(':')
        .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
    {
        target.to_string()
    } else {
        format!("{target}:{DEFAULT_PORT}")
    };
    let mut addrs: Vec<SocketAddr> = with_port.to_socket_addrs()?.collect();
    addrs.sort_by_key(|a| !a.is_ipv4()); // receiver listens on IPv4
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("cannot resolve {target}"))
}

fn pick_receiver() -> Result<(SocketAddr, String)> {
    println!("Looking for receivers on the network...");
    let peers = discovery::discover(Duration::from_millis(1500))?;
    match peers.len() {
        0 => bail!(
            "no receivers found. Run `transfer receive` on the other computer, \
             or pass its IP with --to (check that the firewall allows the app)."
        ),
        1 => Ok((peers[0].addr, peers[0].name.clone())),
        _ => {
            for (i, p) in peers.iter().enumerate() {
                println!("  [{}] {:<24} {}", i + 1, p.name, p.addr);
            }
            print!("Send to which receiver? [1-{}] ", peers.len());
            std::io::stdout().flush()?;
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            let n: usize = line.trim().parse().map_err(|_| anyhow!("invalid choice"))?;
            let p = peers
                .get(n.wrapping_sub(1))
                .ok_or_else(|| anyhow!("invalid choice"))?;
            Ok((p.addr, p.name.clone()))
        }
    }
}
