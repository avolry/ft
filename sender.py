"""
sender.py — Client-mode file sender for the File Transfer Tool.

Flow:
  1. Open the file and compute its SHA-256 hash.
  2. Connect to the receiver over TCP.
  3. Send the binary protocol header.
  4. Send the file in chunks using a sliding-window protocol for flow control.
     - Maintain a window of up to `window_size` unacknowledged chunks.
     - Wait for ACKs before advancing the window.
  5. Wait for the receiver's final status byte (OK or error).
  6. Report success or failure to the user.
"""

import os
import socket
import threading
import queue
import sys
import time

from protocol import (
    pack_header, pack_chunk, unpack_ack,
    ACK_SIZE, STATUS_OK, STATUS_HASH_ERR, STATUS_IO_ERR,
    CHUNK_INDEX_SIZE,
)
from utils import compute_sha256, send_all, recvall, ProgressBar, human_size


class Sender:
    def __init__(
        self,
        filepath: str,
        host: str,
        port: int,
        buffer_size: int = 32768,
        timeout: float = 30.0,
        window_size: int = 16,
    ):
        if not os.path.isfile(filepath):
            raise FileNotFoundError(f"File not found: {filepath}")

        self.filepath = filepath
        self.host = host
        self.port = port
        self.buffer_size = buffer_size
        self.timeout = timeout
        self.window_size = window_size
        self.filename = os.path.basename(filepath)
        self.file_size = os.path.getsize(filepath)

    # ── Public entry point ────────────────────────────────────────────────────

    def run(self):
        print(f"[ft send] File      : {self.filepath}")
        print(f"[ft send] Size      : {human_size(self.file_size)}")
        print(f"[ft send] Target    : {self.host}:{self.port}")
        print(f"[ft send] Chunk     : {human_size(self.buffer_size)}")
        print(f"[ft send] Window    : {self.window_size} chunks")
        print()

        # Phase 1 — hash the file before sending
        print("[ft send] Computing SHA-256 hash…", end=" ", flush=True)
        sha256 = compute_sha256(self.filepath)
        print(f"done ({sha256.hex()[:16]}…)")

        # Phase 2 — connect
        print(f"[ft send] Connecting to {self.host}:{self.port}…", end=" ", flush=True)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect((self.host, self.port))
        except (ConnectionRefusedError, OSError) as e:
            print(f"\n[ft send] Connection failed: {e}")
            sys.exit(1)
        print("connected.")

        try:
            self._transfer(sock, sha256)
        finally:
            sock.close()

    # ── Core transfer logic ───────────────────────────────────────────────────

    def _transfer(self, sock: socket.socket, sha256: bytes):
        # Send header
        header = pack_header(
            file_size=self.file_size,
            sha256_hash=sha256,
            chunk_size=self.buffer_size,
            window_size=self.window_size,
            filename=self.filename,
        )
        send_all(sock, header)

        total_chunks = (
            (self.file_size + self.buffer_size - 1) // self.buffer_size
            if self.file_size > 0 else 1
        )

        progress = ProgressBar(
            total=self.file_size,
            label=self.filename,
        )

        # Sliding window state
        # ack_queue receives acknowledged chunk indices from the ACK reader thread
        ack_queue: queue.Queue = queue.Queue()
        ack_stop = threading.Event()
        ack_thread = threading.Thread(
            target=self._ack_reader,
            args=(sock, ack_queue, ack_stop),
            daemon=True,
        )
        ack_thread.start()

        window: set = set()     # indices of in-flight (unacknowledged) chunks
        next_chunk = 0          # next chunk index to send

        with open(self.filepath, "rb") as f:
            while next_chunk < total_chunks or window:
                # Drain incoming ACKs first
                self._drain_acks(ack_queue, window)

                # Send chunks while window has space and there are chunks left
                while next_chunk < total_chunks and len(window) < self.window_size:
                    data = f.read(self.buffer_size)
                    if not data:
                        break
                    packet = pack_chunk(next_chunk, data)
                    send_all(sock, packet)
                    window.add(next_chunk)
                    progress.update(len(data))
                    next_chunk += 1

                # If window is full or no more chunks, wait briefly for ACKs
                if window:
                    time.sleep(0.001)
                    self._drain_acks(ack_queue, window)

        ack_stop.set()

        # Wait for final status byte from receiver
        try:
            status_byte = recvall(sock, 1)[0]
        except ConnectionError:
            progress.finish(success=False)
            print("[ft send] Connection closed before final status received.")
            sys.exit(1)

        if status_byte == STATUS_OK:
            progress.finish(success=True)
            print("[ft send] ✓ Receiver verified SHA-256 hash. Transfer successful.")
        elif status_byte == STATUS_HASH_ERR:
            progress.finish(success=False)
            print("[ft send] ✗ Receiver reported SHA-256 MISMATCH. File corrupt in transit.")
            sys.exit(1)
        elif status_byte == STATUS_IO_ERR:
            progress.finish(success=False)
            print("[ft send] ✗ Receiver reported an I/O error while writing the file.")
            sys.exit(1)
        else:
            progress.finish(success=False)
            print(f"[ft send] ✗ Unknown status byte: 0x{status_byte:02X}")
            sys.exit(1)

    # ── ACK reader thread ─────────────────────────────────────────────────────

    def _ack_reader(
        self,
        sock: socket.socket,
        ack_queue: queue.Queue,
        stop_event: threading.Event,
    ):
        """
        Background thread: continuously reads 4-byte ACK packets from the
        receiver and puts the acknowledged chunk index into ack_queue.
        """
        while not stop_event.is_set():
            try:
                raw = recvall(sock, ACK_SIZE)
                idx = unpack_ack(raw)
                ack_queue.put(idx)
            except (ConnectionError, OSError):
                break

    def _drain_acks(self, ack_queue: queue.Queue, window: set):
        """Remove all currently available ACKs from the queue."""
        while not ack_queue.empty():
            try:
                idx = ack_queue.get_nowait()
                window.discard(idx)
            except queue.Empty:
                break
