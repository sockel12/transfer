//! LAN auto-discovery over UDP broadcast.
//!
//! Receivers listen on DISCOVERY_PORT and answer "XFR1?" with "XFR1!<tcp port>!<hostname>".

use crate::protocol::*;
use anyhow::Result;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Peer {
    pub name: String,
    pub addr: SocketAddr,
}

/// Spawn a background thread answering discovery queries. Failure is non-fatal
/// (e.g. another receiver on this machine already owns the port).
pub fn spawn_responder(tcp_port: u16) {
    let sock = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, DISCOVERY_PORT)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "warning: auto-discovery disabled (UDP {DISCOVERY_PORT}: {e}); senders must use --to"
            );
            return;
        }
    };
    let reply = format!("{DISCOVERY_REPLY_PREFIX}{tcp_port}!{}", this_host_name());
    std::thread::spawn(move || {
        let mut buf = [0u8; 64];
        loop {
            if let Ok((n, from)) = sock.recv_from(&mut buf)
                && &buf[..n] == DISCOVERY_QUERY
            {
                let _ = sock.send_to(reply.as_bytes(), from);
            }
        }
    });
}

/// Broadcast a query on every IPv4 interface and collect replies for `wait`.
pub fn discover(wait: Duration) -> Result<Vec<Peer>> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    sock.set_broadcast(true)?;

    let mut targets = vec![Ipv4Addr::BROADCAST, Ipv4Addr::LOCALHOST];
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if let if_addrs::IfAddr::V4(v4) = iface.addr
                && let Some(b) = v4.broadcast
                && !v4.ip.is_loopback()
                && !targets.contains(&b)
            {
                targets.push(b);
            }
        }
    }
    for t in &targets {
        let _ = sock.send_to(DISCOVERY_QUERY, (*t, DISCOVERY_PORT));
    }

    let local_ips: Vec<IpAddr> = if_addrs::get_if_addrs()
        .map(|v| v.into_iter().map(|i| i.ip()).collect())
        .unwrap_or_default();

    let mut found: BTreeMap<String, Peer> = BTreeMap::new();
    let deadline = Instant::now() + wait;
    let mut buf = [0u8; 512];
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        if left.is_zero() {
            break;
        }
        sock.set_read_timeout(Some(left))?;
        let Ok((n, from)) = sock.recv_from(&mut buf) else {
            break;
        };
        let Ok(text) = std::str::from_utf8(&buf[..n]) else {
            continue;
        };
        let Some(rest) = text.strip_prefix(DISCOVERY_REPLY_PREFIX) else {
            continue;
        };
        let Some((port, name)) = rest.split_once('!') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        // The same receiver answers on several interfaces; key on hostname+port and
        // prefer a non-loopback address so the shown IP is useful.
        let key = format!("{name}:{port}");
        let peer = Peer {
            name: name.to_string(),
            addr: SocketAddr::new(from.ip(), port),
        };
        let replace = match found.get(&key) {
            None => true,
            Some(old) => old.addr.ip().is_loopback() && !from.ip().is_loopback(),
        };
        if replace {
            found.insert(key, peer);
        }
    }
    let mut peers: Vec<Peer> = found.into_values().collect();
    // Label receivers running on this very machine.
    for p in &mut peers {
        if p.addr.ip().is_loopback() || local_ips.contains(&p.addr.ip()) {
            p.name.push_str(" (this PC)");
        }
    }
    Ok(peers)
}
