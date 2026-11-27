use crate::protocol::*;
use anyhow::{Context, Result, anyhow, bail};
use indicatif::ProgressBar;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Build the manifest: wire entries plus the local path for each.
fn collect(paths: &[PathBuf]) -> Result<(Vec<Entry>, Vec<PathBuf>)> {
    let mut entries = Vec::new();
    let mut locals = Vec::new();
    for root in paths {
        let meta =
            std::fs::metadata(root).with_context(|| format!("cannot read {}", root.display()))?;
        let canon = std::fs::canonicalize(root)?;
        let base_name = canon
            .file_name()
            .ok_or_else(|| anyhow!("cannot send a filesystem root: {}", root.display()))?
            .to_string_lossy()
            .into_owned();

        if meta.is_file() {
            entries.push(file_entry(base_name, &meta));
            locals.push(canon);
            continue;
        }
        for item in walkdir::WalkDir::new(&canon)
            .follow_links(false)
            .sort_by_file_name()
        {
            let item = item?;
            let ft = item.file_type();
            if ft.is_symlink() {
                eprintln!("skipping symlink: {}", item.path().display());
                continue;
            }
            let rel = item.path().strip_prefix(&canon)?;
            let mut wire = base_name.clone();
            for c in rel.components() {
                wire.push('/');
                wire.push_str(&c.as_os_str().to_string_lossy());
            }
            let meta = item.metadata()?;
            if ft.is_dir() {
                entries.push(Entry {
                    kind: KIND_DIR,
                    path: wire,
                    size: 0,
                    mtime_ns: 0,
                });
            } else {
                entries.push(file_entry(wire, &meta));
            }
            locals.push(item.into_path());
        }
    }
    Ok((entries, locals))
}

fn file_entry(path: String, meta: &std::fs::Metadata) -> Entry {
    Entry {
        kind: KIND_FILE,
        path,
        size: meta.len(),
        mtime_ns: meta.modified().map(time_to_ns).unwrap_or(0),
    }
}

/// Send one FILE frame. Always keeps the stream in sync: if the file can't be
/// read fully, the remainder is zero-padded and the frame is flagged as bad so
/// the receiver discards it.
fn send_file(
    w: &mut impl Write,
    index: u32,
    path: &Path,
    buf: &mut [u8],
    pb: &ProgressBar,
) -> Result<u64> {
    let opened = File::open(path).and_then(|f| {
        let len = f.metadata()?.len();
        Ok((f, len))
    });
    let (mut file, size) = match opened {
        Ok(v) => (Some(v.0), v.1),
        Err(e) => {
            pb.println(format!("  ! cannot open {}: {e}", path.display()));
            (None, 0)
        }
    };
    let mut ok = file.is_some();

    write_u8(w, CMD_FILE)?;
    write_u32(w, index)?;
    write_u64(w, size)?;

    let mut hasher = blake3::Hasher::new();
    let mut remaining = size;
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let chunk = &mut buf[..want];
        let n = match file.as_mut().map(|f| f.read(chunk)) {
            Some(Ok(n)) if n > 0 => n,
            other => {
                if let Some(Err(e)) = other {
                    pb.println(format!("  ! read error {}: {e}", path.display()));
                } else if ok {
                    pb.println(format!("  ! {} shrank while sending", path.display()));
                }
                ok = false;
                file = None;
                chunk.fill(0);
                want
            }
        };
        hasher.update(&chunk[..n]);
        w.write_all(&chunk[..n])?;
        remaining -= n as u64;
        pb.inc(n as u64);
    }
    write_u8(w, ok as u8)?;
    w.write_all(hasher.finalize().as_bytes())?;
    Ok(size)
}

pub fn run(paths: &[PathBuf], addr: SocketAddr, label: &str) -> Result<()> {
    let (entries, locals) = collect(paths)?;
    let file_idx: Vec<usize> = (0..entries.len())
        .filter(|&i| entries[i].kind == KIND_FILE)
        .collect();
    let total: u64 = file_idx.iter().map(|&i| entries[i].size).sum();
    if entries.is_empty() {
        bail!("nothing to send");
    }

    println!("Connecting to {label} ({addr})...");
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .with_context(|| format!("could not connect to {addr}"))?;
    stream.set_nodelay(true)?;
    stream.set_write_timeout(Some(Duration::from_secs(120)))?;
    let mut w = BufWriter::with_capacity(CHUNK, stream.try_clone()?);
    let mut r = BufReader::new(stream.try_clone()?);

    write_hello(&mut w, &this_host_name(), &entries)?;
    w.flush()?;
    println!(
        "Waiting for receiver to accept {} file(s), {}...",
        file_idx.len(),
        fmt_bytes(total)
    );
    if read_u8(&mut r).context("receiver closed the connection")? != 1 {
        bail!("receiver declined the transfer");
    }

    // ACKs arrive asynchronously so we never stall per file.
    let (tx, rx) = mpsc::channel::<(u32, u8)>();
    let ack_thread = std::thread::spawn(move || {
        while let (Ok(i), Ok(s)) = (read_u32(&mut r), read_u8(&mut r)) {
            if tx.send((i, s)).is_err() {
                break;
            }
        }
    });

    let pb = progress_bar(total);
    let start = Instant::now();
    let mut buf = vec![0u8; CHUNK];
    let mut attempts = vec![0u32; entries.len()];
    let mut queue = file_idx.clone();
    let mut failed: Vec<(usize, u8)> = Vec::new();
    let mut sent_bytes = 0u64;

    while !queue.is_empty() {
        for &i in &queue {
            pb.set_message(entries[i].path.clone());
            attempts[i] += 1;
            sent_bytes += send_file(&mut w, i as u32, &locals[i], &mut buf, &pb)?;
        }
        w.flush()?;

        let mut retry = Vec::new();
        for _ in 0..queue.len() {
            let (i, status) = rx
                .recv_timeout(Duration::from_secs(300))
                .map_err(|_| anyhow!("connection to receiver lost"))?;
            let i = i as usize;
            if status == ACK_OK {
                continue;
            }
            if attempts[i] < MAX_ATTEMPTS && i < entries.len() {
                pb.println(format!(
                    "  ! {} ({}), retrying",
                    entries[i].path,
                    ack_reason(status)
                ));
                pb.inc_length(entries[i].size);
                retry.push(i);
            } else {
                failed.push((i, status));
            }
        }
        queue = retry;
    }

    write_u8(&mut w, CMD_DONE)?;
    w.flush()?;
    let _ = stream.shutdown(Shutdown::Write);
    let _ = ack_thread.join();
    pb.finish_and_clear();

    let secs = start.elapsed().as_secs_f64().max(0.001);
    let ok_count = file_idx.len() - failed.len();
    println!(
        "Sent {ok_count}/{} file(s), {} in {secs:.1}s ({}/s). {}",
        file_idx.len(),
        fmt_bytes(total),
        fmt_bytes((sent_bytes as f64 / secs) as u64),
        if failed.is_empty() {
            "All checksums verified (BLAKE3)."
        } else {
            ""
        },
    );
    if !failed.is_empty() {
        for (i, s) in &failed {
            eprintln!("FAILED: {} ({})", entries[*i].path, ack_reason(*s));
        }
        bail!(
            "{} file(s) failed after {MAX_ATTEMPTS} attempts",
            failed.len()
        );
    }
    Ok(())
}
