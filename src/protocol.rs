//! Wire protocol (all integers little-endian).
//!
//! Sender -> Receiver
//!   HELLO   : magic "XFR1", name:str, count:u32, count * Entry
//!   Entry   : kind:u8, path:str ('/'-separated, relative), size:u64, mtime_ns:u64 (0 = unknown)
//!   FILE    : 0x01, index:u32, size:u64, data[size], ok:u8, blake3[32]
//!   DONE    : 0x02
//!
//! Receiver -> Sender
//!   ACCEPT  : u8 (1 = accepted, 0 = rejected)
//!   ACK     : index:u32, status:u8   (one per FILE frame, sent asynchronously)
//!
//! str = len:u16 + UTF-8 bytes.
//!
//! The sender hashes exactly the bytes it puts on the wire; the receiver hashes
//! exactly the bytes it reads off the wire and writes to disk. A file is only
//! moved into place when both hashes match. Failed files are re-sent.

use anyhow::{Result, bail};
use std::io::{Read, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const MAGIC: &[u8; 4] = b"XFR1";
pub const DEFAULT_PORT: u16 = 7878;
pub const DISCOVERY_PORT: u16 = 7879;
pub const DISCOVERY_QUERY: &[u8] = b"XFR1?";
pub const DISCOVERY_REPLY_PREFIX: &str = "XFR1!";

/// I/O chunk size for file and socket reads/writes.
pub const CHUNK: usize = 1 << 20;
/// Number of times a single file is attempted before giving up.
pub const MAX_ATTEMPTS: u32 = 3;

pub const KIND_FILE: u8 = 0;
pub const KIND_DIR: u8 = 1;

pub const CMD_FILE: u8 = 1;
pub const CMD_DONE: u8 = 2;

pub const ACK_OK: u8 = 0;
pub const ACK_HASH_MISMATCH: u8 = 1;
pub const ACK_SENDER_ERROR: u8 = 2;
pub const ACK_WRITE_ERROR: u8 = 3;

const MAX_ENTRIES: u32 = 50_000_000;

pub fn ack_reason(status: u8) -> &'static str {
    match status {
        ACK_OK => "ok",
        ACK_HASH_MISMATCH => "checksum mismatch",
        ACK_SENDER_ERROR => "sender could not read file",
        ACK_WRITE_ERROR => "receiver could not write file",
        _ => "unknown error",
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub kind: u8,
    pub path: String,
    pub size: u64,
    pub mtime_ns: u64,
}

pub fn time_to_ns(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

pub fn ns_to_time(ns: u64) -> Option<SystemTime> {
    (ns != 0).then(|| UNIX_EPOCH + Duration::from_nanos(ns))
}

pub fn write_u8(w: &mut impl Write, v: u8) -> Result<()> {
    w.write_all(&[v])?;
    Ok(())
}
pub fn write_u32(w: &mut impl Write, v: u32) -> Result<()> {
    w.write_all(&v.to_le_bytes())?;
    Ok(())
}
pub fn write_u64(w: &mut impl Write, v: u64) -> Result<()> {
    w.write_all(&v.to_le_bytes())?;
    Ok(())
}
pub fn write_str(w: &mut impl Write, s: &str) -> Result<()> {
    let len: u16 = s
        .len()
        .try_into()
        .map_err(|_| anyhow::anyhow!("string too long: {s}"))?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(s.as_bytes())?;
    Ok(())
}

pub fn read_u8(r: &mut impl Read) -> Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}
pub fn read_u32(r: &mut impl Read) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}
pub fn read_u64(r: &mut impl Read) -> Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}
pub fn read_str(r: &mut impl Read) -> Result<String> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b)?;
    let mut buf = vec![0u8; u16::from_le_bytes(b) as usize];
    r.read_exact(&mut buf)?;
    Ok(String::from_utf8(buf)?)
}

pub fn write_hello(w: &mut impl Write, name: &str, entries: &[Entry]) -> Result<()> {
    w.write_all(MAGIC)?;
    write_str(w, name)?;
    write_u32(w, entries.len().try_into()?)?;
    for e in entries {
        write_u8(w, e.kind)?;
        write_str(w, &e.path)?;
        write_u64(w, e.size)?;
        write_u64(w, e.mtime_ns)?;
    }
    Ok(())
}

pub fn read_hello(r: &mut impl Read) -> Result<(String, Vec<Entry>)> {
    let mut magic = [0u8; 4];
    r.read_exact(&mut magic)?;
    if &magic != MAGIC {
        bail!("not a transfer client (bad magic / incompatible version)");
    }
    let name = read_str(r)?;
    let count = read_u32(r)?;
    if count > MAX_ENTRIES {
        bail!("too many entries: {count}");
    }
    let mut entries = Vec::with_capacity(count.min(100_000) as usize);
    for _ in 0..count {
        let kind = read_u8(r)?;
        if kind != KIND_FILE && kind != KIND_DIR {
            bail!("bad entry kind {kind}");
        }
        let path = read_str(r)?;
        let size = read_u64(r)?;
        let mtime_ns = read_u64(r)?;
        entries.push(Entry {
            kind,
            path,
            size,
            mtime_ns,
        });
    }
    Ok((name, entries))
}

pub fn progress_bar(total: u64) -> indicatif::ProgressBar {
    let pb = indicatif::ProgressBar::new(total);
    pb.set_style(
        indicatif::ProgressStyle::with_template(
            "{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} {binary_bytes_per_sec} ETA {eta}\n  {wide_msg}",
        )
        .unwrap()
        .progress_chars("=> "),
    );
    pb.enable_steady_tick(Duration::from_millis(100));
    pb
}

pub fn fmt_bytes(n: u64) -> String {
    indicatif::BinaryBytes(n).to_string()
}

pub fn this_host_name() -> String {
    gethostname::gethostname().to_string_lossy().into_owned()
}
