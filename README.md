# transfer

Fast, checksum-verified file transfer between computers on the same network (Windows, macOS, Linux).

## Usage

On the receiving PC:

```sh
transfer receive -d ~/Downloads        # asks before accepting each transfer
transfer receive -d ~/Downloads -y     # accept automatically
```

On the sending PC:

```sh
transfer send movie.mkv photos/        # finds the receiver automatically
transfer send big.iso --to 192.168.1.20
transfer list                          # show receivers on the network
```

Options: `--port` (default 7878), `--overwrite` (otherwise existing files are kept and the new one is saved as `name (1).ext`).

## How it works

- **Speed:** plain TCP with 1 MiB buffers, no per-file round trips (ACKs are asynchronous), and a finisher thread pool on the receiver so per-file filesystem work overlaps with the network.
- **Integrity:** every file is hashed with BLAKE3 on both ends. A file is written to a hidden `.xfer-part` temp file, `fsync`ed, and only renamed into place if the hashes match. Mismatched or unreadable files are re-sent automatically (up to 3 attempts); the sender exits non-zero if any file ultimately fails.
- **Safety:** incoming paths are sanitized (no `..`, absolute paths, or Windows-reserved names), so a sender can never write outside the target folder. Folders, empty folders and modification times are preserved; symlinks are skipped.
- **Discovery:** UDP broadcast on port 7879. If it is blocked, use `--to <ip>`.

## Building

```sh
cargo build --release      # -> target/release/transfer(.exe)
```

Build on each OS, or cross-compile for a Mac from that Mac:
`rustup target add aarch64-apple-darwin x86_64-apple-darwin` and `cargo build --release --target <target>`.

## Firewall

The first time `transfer receive` runs, Windows Defender Firewall and macOS will ask whether to allow incoming connections; allow it on private networks. Otherwise open TCP 7878 and UDP 7879.

The transfer is not encrypted. It is meant for trusted home and office networks.
