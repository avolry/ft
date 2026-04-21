"""
utils.py — Shared utilities for the File Transfer Tool.

Provides:
  - compute_sha256()    : hash a file in chunks
  - recvall()           : read exactly N bytes from a socket
  - send_all()          : write all bytes to a socket
  - ProgressBar         : terminal progress display
  - human_size()        : pretty-print byte counts
  - human_rate()        : pretty-print transfer rates
"""

import hashlib
import socket
import sys
import time
import os


# ── Hashing ────────────────────────────────────────────────────────────────────

def compute_sha256(filepath: str, chunk_size: int = 65536) -> bytes:
    """Return the SHA-256 digest of a file as raw bytes (32 bytes)."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while True:
            block = f.read(chunk_size)
            if not block:
                break
            h.update(block)
    return h.digest()


def hash_bytes(data: bytes) -> bytes:
    """Return SHA-256 of in-memory bytes."""
    return hashlib.sha256(data).digest()


# ── Socket I/O ─────────────────────────────────────────────────────────────────

def recvall(sock: socket.socket, n: int) -> bytes:
    """
    Read exactly n bytes from sock.
    Raises ConnectionError if the connection closes before n bytes are received.
    """
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(
                f"Connection closed after {len(buf)}/{n} bytes"
            )
        buf.extend(chunk)
    return bytes(buf)


def send_all(sock: socket.socket, data: bytes) -> None:
    """
    Send all bytes in data over sock.
    Raises ConnectionError if the socket closes mid-send.
    """
    total_sent = 0
    mv = memoryview(data)
    while total_sent < len(data):
        sent = sock.send(mv[total_sent:])
        if sent == 0:
            raise ConnectionError("Socket closed during send")
        total_sent += sent


# ── Human-readable formatting ──────────────────────────────────────────────────

def human_size(n: int) -> str:
    """Convert bytes to a human-readable string (e.g. '1.23 MB')."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.2f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024
    return f"{n:.2f} PB"


def human_rate(bps: float) -> str:
    """Convert bytes-per-second to a readable rate."""
    return human_size(int(bps)) + "/s"


# ── Progress Bar ───────────────────────────────────────────────────────────────

class ProgressBar:
    """
    A terminal progress bar that shows:
      Filename  [████████░░░░]  45.3 MB / 100.0 MB  (9.21 MB/s)  ETA: 6s
    """

    BAR_WIDTH = 30

    def __init__(self, total: int, label: str = "", width: int = BAR_WIDTH):
        self.total = total
        self.label = label[:20].ljust(20)
        self.width = width
        self._transferred = 0
        self._start = time.monotonic()
        self._last_print = 0.0
        self._done = False

    def update(self, n: int) -> None:
        """Add n bytes to the running total and maybe redraw."""
        self._transferred += n
        now = time.monotonic()
        # Throttle redraws to ~10 fps
        if now - self._last_print >= 0.1 or self._transferred >= self.total:
            self._draw(now)
            self._last_print = now

    def _draw(self, now: float) -> None:
        elapsed = max(now - self._start, 1e-9)
        rate = self._transferred / elapsed

        pct = self._transferred / self.total if self.total > 0 else 0
        filled = int(self.width * pct)
        bar = "█" * filled + "░" * (self.width - filled)

        done_str = human_size(self._transferred)
        total_str = human_size(self.total)
        rate_str = human_rate(rate)

        if rate > 0 and self._transferred < self.total:
            remaining = (self.total - self._transferred) / rate
            eta = f"ETA: {int(remaining)}s"
        elif self._transferred >= self.total:
            eta = f"done in {elapsed:.1f}s"
        else:
            eta = "ETA: --"

        line = (
            f"\r{self.label}  [{bar}]  "
            f"{done_str} / {total_str}  "
            f"({rate_str})  {eta}  "
        )
        sys.stdout.write(line)
        sys.stdout.flush()

    def finish(self, success: bool = True) -> None:
        if not self._done:
            self._done = True
            now = time.monotonic()
            self._transferred = self.total if success else self._transferred
            self._draw(now)
            status = "✓ Transfer complete" if success else "✗ Transfer failed"
            print(f"\n{status}")
