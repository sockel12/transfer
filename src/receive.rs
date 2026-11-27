use crate::discovery;
use crate::protocol::*;
use anyhow::{Context, Result, bail};
use indicatif::ProgressBar;
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

pub struct Options {
    pub dir: PathBuf,
    pub port: u16,
    pub yes: bool,
    pub overwrite: bool,
}

pub fn run(opts: Options) -> Result<()> {
    std::fs::create_dir_all(&opts.dir)?;
    let dir = std::fs::canonicalize(&opts.dir)?;
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, opts.port))
        .with_context(|| format!("cannot listen on port {}", opts.port))?;
    discovery::spawn_responder(opts.port);

    println!("Receiving into {}", display_path(&dir));
    println!("This PC: {}  (port {})", this_host_name(), opts.port);
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for i in ifaces
            .iter()
            .filter(|i| i.ip().is_ipv4() && !i.is_loopback())
        {
            println!("  {:<16} {}", i.ip(), i.name);
        }
    }
    println!("Waiting for senders... (Ctrl+C to stop)");

    let opts = Arc::new(Options { dir, ..opts });
    let prompt_lock = Arc::new(Mutex::new(()));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let opts = opts.clone();
        let lock = prompt_lock.clone();
        std::thread::spawn(move || {
            let peer = stream
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_default();
            if let Err(e) = handle(stream, &opts, &lock) {
                eprintln!("transfer from {peer} failed: {e:#}");
            }
        });
    }
    Ok(())
}

fn handle(stream: TcpStream, opts: &Options, prompt_lock: &Mutex<()>) -> Result<()> {
    stream.set_nodelay(true)?;
    let peer = stream.peer_addr()?;
    let mut r = BufReader::with_capacity(CHUNK, stream.try_clone()?);
    let mut w = BufWriter::new(stream.try_clone()?);

    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let (sender, entries) = read_hello(&mut r)?;
    let targets: Vec<PathBuf> = entries
        .iter()
        .map(|e| sanitize(&e.path).map(|p| opts.dir.join(p)))
        .collect::<Result<_>>()?;
    let n_files = entries.iter().filter(|e| e.kind == KIND_FILE).count();
    let total: u64 = entries
        .iter()
        .filter(|e| e.kind == KIND_FILE)
        .map(|e| e.size)
        .sum();

    let accepted = {
        let _g = prompt_lock.lock().unwrap();
        println!(
            "\nIncoming from {sender} ({}): {n_files} file(s), {}",
            peer.ip(),
            fmt_bytes(total)
        );
        for e in entries.iter().filter(|e| !e.path.contains('/')).take(10) {
            println!("  {}{}", e.path, if e.kind == KIND_DIR { "/" } else { "" });
        }
        opts.yes || ask("Accept? [y/N] ")
    };
    write_u8(&mut w, accepted as u8)?;
    w.flush()?;
    if !accepted {
        println!("Declined.");
        return Ok(());
    }

    for (e, t) in entries.iter().zip(&targets) {
        if e.kind == KIND_DIR {
            std::fs::create_dir_all(t)?;
        }
    }

    stream.set_read_timeout(Some(Duration::from_secs(120)))?;
    let shared = Shared {
        acks: Mutex::new(w),
        rename_lock: Mutex::new(()),
        overwrite: opts.overwrite,
        ok: AtomicUsize::new(0),
        bad: AtomicUsize::new(0),
        pb: progress_bar(total),
    };
    let start = Instant::now();

    // Finisher pool: fsync + timestamp + rename + ACK happen off the network
    // thread, so slow per-file filesystem work (and antivirus scans on close)
    // overlaps with receiving the next files.
    let (tx, rx) = mpsc::sync_channel::<Finish>(64);
    let rx = Mutex::new(rx);
    let bytes = std::thread::scope(|s| {
        for _ in 0..FINISHERS {
            s.spawn(|| finisher(&rx, &shared));
        }
        let res = network_loop(&mut r, &entries, &targets, &shared, &tx);
        drop(tx);
        res
    })?;

    shared.pb.finish_and_clear();
    let (ok, bad) = (shared.ok.into_inner(), shared.bad.into_inner());
    let secs = start.elapsed().as_secs_f64().max(0.001);
    let note = if bad > 0 {
        format!("{bad} bad attempt(s) rejected and re-requested")
    } else {
        "all checksums verified".to_string()
    };
    println!(
        "Received {ok} file(s) from {sender}, {} in {secs:.1}s ({}/s), {note}.",
        fmt_bytes(bytes),
        fmt_bytes((bytes as f64 / secs) as u64)
    );
    Ok(())
}

const FINISHERS: usize = 8;

struct Shared {
    acks: Mutex<BufWriter<TcpStream>>,
    rename_lock: Mutex<()>,
    overwrite: bool,
    ok: AtomicUsize,
    bad: AtomicUsize,
    pb: ProgressBar,
}

impl Shared {
    fn ack(&self, index: u32, status: u8, path: &str) {
        if status == ACK_OK {
            self.ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.bad.fetch_add(1, Ordering::Relaxed);
            self.pb
                .println(format!("  ! {path}: {}", ack_reason(status)));
        }
        let mut w = self.acks.lock().unwrap();
        let _ = write_u32(&mut *w, index)
            .and_then(|_| write_u8(&mut *w, status))
            .and_then(|_| Ok(w.flush()?));
    }
}

/// A fully received, checksum-verified temp file waiting to be moved into place.
struct Finish {
    index: u32,
    file: File,
    tmp: PathBuf,
    target: PathBuf,
    mtime_ns: u64,
    display: String,
}

fn finisher(rx: &Mutex<mpsc::Receiver<Finish>>, shared: &Shared) {
    loop {
        let job = { rx.lock().unwrap().recv() };
        let Ok(job) = job else { return };
        let Finish {
            index,
            file,
            tmp,
            target,
            mtime_ns,
            display,
        } = job;
        let result = (|| -> std::io::Result<()> {
            if let Some(t) = ns_to_time(mtime_ns) {
                let _ = file.set_modified(t);
            }
            file.sync_all()?;
            drop(file);
            let _g = shared.rename_lock.lock().unwrap();
            let dest = if shared.overwrite {
                target.clone()
            } else {
                unique_path(&target)
            };
            std::fs::rename(&tmp, &dest)
        })();
        let status = if result.is_ok() {
            ACK_OK
        } else {
            let _ = std::fs::remove_file(&tmp);
            ACK_WRITE_ERROR
        };
        shared.ack(index, status, &display);
    }
}

fn network_loop(
    r: &mut impl Read,
    entries: &[Entry],
    targets: &[PathBuf],
    shared: &Shared,
    tx: &mpsc::SyncSender<Finish>,
) -> Result<u64> {
    let mut buf = vec![0u8; CHUNK];
    let mut seen = HashSet::new();
    let mut bytes = 0u64;
    loop {
        match read_u8(r)? {
            CMD_FILE => {
                let index = read_u32(r)?;
                let size = read_u64(r)?;
                let i = index as usize;
                if i >= entries.len() || entries[i].kind != KIND_FILE {
                    bail!("sender referenced invalid entry {index}");
                }
                if !seen.insert(i) {
                    shared.pb.inc_length(size); // a retry
                }
                shared.pb.set_message(entries[i].path.clone());
                let target = &targets[i];
                let tmp = target.with_file_name(format!(
                    ".{}.{index}.xfer-part",
                    target.file_name().unwrap().to_string_lossy()
                ));
                let (file, status) = receive_data(r, size, &tmp, &mut buf, &shared.pb)?;
                bytes += size;
                match file {
                    Some(file) if status == ACK_OK => tx.send(Finish {
                        index,
                        file,
                        tmp,
                        target: target.clone(),
                        mtime_ns: entries[i].mtime_ns,
                        display: entries[i].path.clone(),
                    })?,
                    _ => {
                        let _ = std::fs::remove_file(&tmp);
                        shared.ack(index, status, &entries[i].path);
                    }
                }
            }
            CMD_DONE => return Ok(bytes),
            c => bail!("protocol error: unknown command {c}"),
        }
    }
}

/// Stream one file's data into `tmp` while hashing it, then check the hash.
/// Always consumes exactly `size + 33` bytes so the stream stays in sync.
fn receive_data(
    r: &mut impl Read,
    size: u64,
    tmp: &Path,
    buf: &mut [u8],
    pb: &ProgressBar,
) -> Result<(Option<File>, u8)> {
    let mut file = tmp
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|_| File::create(tmp))
        .ok();
    let mut write_failed = file.is_none();

    let mut hasher = blake3::Hasher::new();
    let mut remaining = size;
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = r.read(&mut buf[..want])?;
        if n == 0 {
            bail!("connection closed mid-file");
        }
        hasher.update(&buf[..n]);
        if let Some(f) = file.as_mut()
            && f.write_all(&buf[..n]).is_err()
        {
            write_failed = true;
            file = None;
        }
        remaining -= n as u64;
        pb.inc(n as u64);
    }
    let sender_ok = read_u8(r)? == 1;
    let mut expected = [0u8; 32];
    r.read_exact(&mut expected)?;

    let status = if !sender_ok {
        ACK_SENDER_ERROR
    } else if hasher.finalize() != blake3::Hash::from_bytes(expected) {
        ACK_HASH_MISMATCH
    } else if write_failed {
        ACK_WRITE_ERROR
    } else {
        ACK_OK
    };
    Ok((file, status))
}

/// "photo.jpg" -> "photo (1).jpg" if it already exists.
fn unique_path(p: &Path) -> PathBuf {
    if !p.exists() {
        return p.to_path_buf();
    }
    let stem = p.file_stem().unwrap_or_default().to_string_lossy();
    let ext = p
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    (1..)
        .map(|n| p.with_file_name(format!("{stem} ({n}){ext}")))
        .find(|c| !c.exists())
        .unwrap()
}

/// Turn a '/'-separated wire path into a safe relative path. Rejects anything
/// that could escape the destination folder.
pub fn sanitize(wire: &str) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for comp in wire.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." || comp.contains('\0') {
            bail!("unsafe path from sender: {wire:?}");
        }
        out.push(clean_component(comp));
    }
    if out.as_os_str().is_empty() || !out.is_relative() {
        bail!("unsafe path from sender: {wire:?}");
    }
    Ok(out)
}

#[cfg(windows)]
fn clean_component(c: &str) -> String {
    let mut s: String = c
        .chars()
        .map(|ch| {
            if "<>:\"|?*\\".contains(ch) || (ch as u32) < 32 {
                '_'
            } else {
                ch
            }
        })
        .collect();
    while s.ends_with('.') || s.ends_with(' ') {
        s.pop();
    }
    if s.is_empty() {
        s.push('_');
    }
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    let stem = s
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    if RESERVED.contains(&stem.as_str()) {
        s.insert(0, '_');
    }
    s
}

#[cfg(not(windows))]
fn clean_component(c: &str) -> String {
    c.to_string()
}

fn ask(q: &str) -> bool {
    print!("{q}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn display_path(p: &Path) -> String {
    let s = p.display().to_string();
    s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s)
}

#[cfg(test)]
mod tests {
    use super::sanitize;

    #[test]
    fn rejects_traversal() {
        for bad in ["", "..", "a/../b", "/etc/passwd", "a//b", "./a", "a/."] {
            assert!(sanitize(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn accepts_normal() {
        assert!(sanitize("folder/sub/file.txt").is_ok());
        assert!(sanitize("file name (1).tar.gz").is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn windows_cleanup() {
        assert!(sanitize("C:/x").unwrap().is_relative());
        assert_eq!(sanitize("a\\..\\b").unwrap().to_str().unwrap(), "a_.._b");
        assert_eq!(sanitize("CON.txt").unwrap().to_str().unwrap(), "_CON.txt");
        assert_eq!(
            sanitize("what?.txt").unwrap().to_str().unwrap(),
            "what_.txt"
        );
    }
}
