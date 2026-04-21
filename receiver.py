"""
receiver.py — Server-mode file receiver for the File Transfer Tool.

Flow:
  1. Bind a TCP socket to the specified port and wait for one connection.
  2. Read and parse the binary protocol header.
  3. Receive file chunks in order; ACK each chunk to the sender.
  4. Write chunks to disk as they arrive (buffered I/O).
  5. After all chunks are received, compute the SHA-256 of the written file.
  6. Compare hash to the one in the header.
  7. Send the final status byte (OK / hash-error / io-error).
  8. On hash mismatch, delete the partial/corrupt output file.
"""

import os
import socket
import sys
import time

from protocol import (
    unpack_header, pack_ack,
    STATUS_OK, STATUS_HASH_ERR, STATUS_IO_ERR,
    CHUNK_INDEX_SIZE, FIXED_HEADER_SIZE, MAX_FILENAME_BYTES,
)
from utils import compute_sha256, send_all, recvall, ProgressBar, human_size


# Maximum header bytes we'll try to read in one go:
# fixed header + max filename + 1 terminator
_MAX_HEADER_BYTES = FIXED_HEADER_SIZE + MAX_FILENAME_BYTES + 1


class Receiver:
    def __init__(
        self,
        port: int = 9000,
        output_path: str = None,
        buffer_size: int = 32768,
        timeout: float = 30.0,
        window_size: int = 16,
    ):
        self.port = port
        self.output_path = output_path  # None → infer from header filename
        self.buffer_size = buffer_size
        self.timeout = timeout
        self.window_size = window_size

    # ── Public entry point ────────────────────────────────────────────────────

    def run(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("", self.port))
        except OSError as e:
            print(f"[ft recv] Cannot bind to port {self.port}: {e}")
            sys.exit(1)

        srv.listen(1)
        print(f"[ft recv] Listening on port {self.port}…")

        try:
            conn, addr = srv.accept()
        except KeyboardInterrupt:
            print("\n[ft recv] Aborted.")
            srv.close()
            return

        print(f"[ft recv] Connection from {addr[0]}:{addr[1]}")
        conn.settimeout(self.timeout)

        try:
            self._receive(conn)
        except Exception as e:
            print(f"\n[ft recv] Unexpected error: {e}")
        finally:
            conn.close()
            srv.close()

    # ── Core receive logic ────────────────────────────────────────────────────

    def _receive(self, conn: socket.socket):
        # ── 1. Read header ──────────────────────────────────────────────────
        # Read the fixed portion first, then peek at filename_len to read the rest.
        import struct as _struct
        fixed_raw = recvall(conn, FIXED_HEADER_SIZE)
        # filename_len is the last 2 bytes of the fixed header
        fname_len, = _struct.unpack_from("!H", fixed_raw, FIXED_HEADER_SIZE - 2)
        # Read: filename bytes + 1 terminator byte
        remainder = recvall(conn, fname_len + 1)
        raw_header = fixed_raw + remainder
        try:
            hdr = unpack_header(raw_header)
        except ValueError as e:
            print(f"[ft recv] Invalid header: {e}")
            sys.exit(1)

        file_size   = hdr["file_size"]
        sha256_hash = hdr["sha256_hash"]
        chunk_size  = hdr["chunk_size"]
        window_size = hdr["window_size"]
        filename    = hdr["filename"]
        header_len  = hdr["header_size"]

        # Determine output path
        output_path = self.output_path or filename
        # Avoid overwriting without a suffix
        if os.path.exists(output_path):
            base, ext = os.path.splitext(output_path)
            output_path = f"{base}_{int(time.time())}{ext}"
            print(f"[ft recv] Output exists; saving as: {output_path}")

        print(f"[ft recv] Filename  : {filename}")
        print(f"[ft recv] File size : {human_size(file_size)}")
        print(f"[ft recv] Chunk size: {human_size(chunk_size)}")
        print(f"[ft recv] Window    : {window_size} chunks")
        print(f"[ft recv] Saving to : {output_path}")
        print()

        total_chunks = (
            (file_size + chunk_size - 1) // chunk_size
            if file_size > 0 else 1
        )

        progress = ProgressBar(total=file_size, label=filename)

        # ── 2. Receive chunks and write to disk ─────────────────────────────
        # Chunks may arrive slightly out of order within the window,
        # so we buffer them and write in strict sequence.
        pending: dict = {}          # chunk_index → data
        next_write = 0              # next chunk index to write to disk
        bytes_written = 0

        try:
            with open(output_path, "wb") as out_f:
                for _ in range(total_chunks):
                    # Read chunk index prefix
                    idx_raw = recvall(conn, CHUNK_INDEX_SIZE)
                    import struct
                    chunk_idx, = struct.unpack("!I", idx_raw)

                    # Read the actual data (may be smaller for last chunk)
                    if chunk_idx == total_chunks - 1:
                        remaining = file_size - chunk_size * (total_chunks - 1)
                        data_size = remaining if remaining > 0 else chunk_size
                    else:
                        data_size = chunk_size

                    data = recvall(conn, data_size)

                    # Send ACK immediately
                    send_all(conn, pack_ack(chunk_idx))

                    # Buffer chunk
                    pending[chunk_idx] = data

                    # Flush any consecutive chunks to disk
                    while next_write in pending:
                        chunk_data = pending.pop(next_write)
                        out_f.write(chunk_data)
                        bytes_written += len(chunk_data)
                        progress.update(len(chunk_data))
                        next_write += 1

        except (ConnectionError, OSError) as e:
            progress.finish(success=False)
            print(f"[ft recv] I/O error during transfer: {e}")
            self._cleanup(output_path)
            send_all(conn, bytes([STATUS_IO_ERR]))
            sys.exit(1)

        # ── 3. Verify SHA-256 ───────────────────────────────────────────────
        print("[ft recv] Verifying SHA-256 hash…", end=" ", flush=True)
        actual_hash = compute_sha256(output_path)

        if actual_hash == sha256_hash:
            print(f"OK ({actual_hash.hex()[:16]}…)")
            progress.finish(success=True)
            send_all(conn, bytes([STATUS_OK]))
            print(f"[ft recv] ✓ File saved to: {output_path}")
        else:
            print("MISMATCH!")
            progress.finish(success=False)
            print(f"[ft recv] Expected: {sha256_hash.hex()}")
            print(f"[ft recv] Got     : {actual_hash.hex()}")
            send_all(conn, bytes([STATUS_HASH_ERR]))
            self._cleanup(output_path)
            print("[ft recv] ✗ Corrupt file deleted.")
            sys.exit(1)

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _cleanup(path: str):
        """Remove a partial or corrupt output file."""
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError:
            pass
