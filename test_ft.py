"""
test_ft.py — Test suite for the File Transfer Tool.

Covers:
  Phase 3: Unit tests — checksum, protocol header packing/unpacking
  Phase 4: Integration tests — loopback transfers at 1 KB, 1 MB, 10 MB
            (skipping 1 GB by default; set FT_LARGE_TEST=1 to enable)

Run with:
  python test_ft.py
  python test_ft.py -v          # verbose
"""

import hashlib
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest

# ── make imports work from this directory ─────────────────────────────────────
sys.path.insert(0, os.path.dirname(__file__))

from protocol import (
    pack_header, unpack_header,
    pack_chunk, unpack_chunk_index,
    pack_ack, unpack_ack,
    MAGIC, STATUS_OK, STATUS_HASH_ERR,
    FIXED_HEADER_SIZE,
)
from utils import compute_sha256, recvall, send_all, human_size, ProgressBar
from sender import Sender
from receiver import Receiver


# ══════════════════════════════════════════════════════════════════════════════
# Unit Tests — Protocol
# ══════════════════════════════════════════════════════════════════════════════

class TestProtocolHeader(unittest.TestCase):
    """Pack → unpack round-trip tests for the binary header."""

    def _make_hash(self):
        return hashlib.sha256(b"test").digest()

    def test_roundtrip_simple(self):
        h = self._make_hash()
        raw = pack_header(
            file_size=1234567,
            sha256_hash=h,
            chunk_size=32768,
            window_size=16,
            filename="hello.txt",
        )
        parsed = unpack_header(raw)
        self.assertEqual(parsed["magic"], MAGIC)
        self.assertEqual(parsed["file_size"], 1234567)
        self.assertEqual(parsed["sha256_hash"], h)
        self.assertEqual(parsed["chunk_size"], 32768)
        self.assertEqual(parsed["window_size"], 16)
        self.assertEqual(parsed["filename"], "hello.txt")

    def test_roundtrip_empty_filename(self):
        h = self._make_hash()
        raw = pack_header(1, h, 8192, 8, "")
        parsed = unpack_header(raw)
        self.assertEqual(parsed["filename"], "")

    def test_roundtrip_unicode_filename(self):
        h = self._make_hash()
        name = "文件传输.tar.gz"
        raw = pack_header(999, h, 4096, 4, name)
        parsed = unpack_header(raw)
        self.assertEqual(parsed["filename"], name)

    def test_bad_magic_raises(self):
        h = self._make_hash()
        raw = bytearray(pack_header(100, h, 4096, 4, "f.bin"))
        # Corrupt the magic bytes
        raw[0] = 0xDE
        with self.assertRaises(ValueError):
            unpack_header(bytes(raw))

    def test_bad_terminator_raises(self):
        h = self._make_hash()
        raw = bytearray(pack_header(100, h, 4096, 4, "f.bin"))
        # Corrupt the last byte (terminator)
        raw[-1] = 0x00
        with self.assertRaises(ValueError):
            unpack_header(bytes(raw))

    def test_zero_file_size(self):
        h = self._make_hash()
        raw = pack_header(0, h, 4096, 4, "empty.bin")
        parsed = unpack_header(raw)
        self.assertEqual(parsed["file_size"], 0)

    def test_large_file_size(self):
        h = self._make_hash()
        big = 10 * 1024 ** 4   # 10 TB
        raw = pack_header(big, h, 65536, 32, "huge.bin")
        parsed = unpack_header(raw)
        self.assertEqual(parsed["file_size"], big)


class TestProtocolChunks(unittest.TestCase):
    """Chunk and ACK packet helpers."""

    def test_chunk_roundtrip(self):
        data = b"hello world" * 100
        packet = pack_chunk(42, data)
        idx = unpack_chunk_index(packet)
        self.assertEqual(idx, 42)
        self.assertEqual(packet[4:], data)

    def test_ack_roundtrip(self):
        for i in [0, 1, 255, 65535, 2**32 - 1]:
            raw = pack_ack(i)
            self.assertEqual(unpack_ack(raw), i)


# ══════════════════════════════════════════════════════════════════════════════
# Unit Tests — SHA-256
# ══════════════════════════════════════════════════════════════════════════════

class TestChecksum(unittest.TestCase):
    """compute_sha256 correctness tests."""

    def _write_temp(self, content: bytes) -> str:
        fd, path = tempfile.mkstemp()
        with os.fdopen(fd, "wb") as f:
            f.write(content)
        return path

    def test_known_hash(self):
        content = b"The quick brown fox jumps over the lazy dog"
        expected = hashlib.sha256(content).digest()
        path = self._write_temp(content)
        try:
            self.assertEqual(compute_sha256(path), expected)
        finally:
            os.unlink(path)

    def test_empty_file(self):
        expected = hashlib.sha256(b"").digest()
        path = self._write_temp(b"")
        try:
            self.assertEqual(compute_sha256(path), expected)
        finally:
            os.unlink(path)

    def test_large_file_hash(self):
        content = os.urandom(2 * 1024 * 1024)  # 2 MB of random data
        expected = hashlib.sha256(content).digest()
        path = self._write_temp(content)
        try:
            self.assertEqual(compute_sha256(path), expected)
        finally:
            os.unlink(path)


# ══════════════════════════════════════════════════════════════════════════════
# Unit Tests — Utilities
# ══════════════════════════════════════════════════════════════════════════════

class TestUtils(unittest.TestCase):
    def test_human_size(self):
        self.assertEqual(human_size(0), "0 B")
        self.assertIn("KB", human_size(1024))
        self.assertIn("MB", human_size(1024 ** 2))
        self.assertIn("GB", human_size(1024 ** 3))

    def test_recvall_exact(self):
        """recvall reads exactly N bytes over a socket pair."""
        server_sock, client_sock = socket.socketpair()
        data = os.urandom(256)
        server_sock.sendall(data)
        received = recvall(client_sock, 256)
        self.assertEqual(received, data)
        server_sock.close()
        client_sock.close()

    def test_recvall_partial_sends(self):
        """recvall reassembles data sent in small pieces."""
        server_sock, client_sock = socket.socketpair()
        data = os.urandom(1000)

        def sender():
            for i in range(0, len(data), 100):
                server_sock.send(data[i:i + 100])
                time.sleep(0.001)

        t = threading.Thread(target=sender, daemon=True)
        t.start()
        received = recvall(client_sock, 1000)
        t.join()
        self.assertEqual(received, data)
        server_sock.close()
        client_sock.close()

    def test_recvall_connection_closed(self):
        """recvall raises ConnectionError if socket closes early."""
        server_sock, client_sock = socket.socketpair()
        server_sock.send(b"abc")
        server_sock.close()
        with self.assertRaises(ConnectionError):
            recvall(client_sock, 100)
        client_sock.close()


# ══════════════════════════════════════════════════════════════════════════════
# Integration Tests — Loopback transfer
# ══════════════════════════════════════════════════════════════════════════════

def _find_free_port() -> int:
    """Bind to port 0 and let the OS pick a free port."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _loopback_transfer(
    content: bytes,
    chunk_size: int = 32768,
    window_size: int = 8,
) -> tuple[bool, bytes]:
    """
    Run a complete sender↔receiver transfer in memory using loopback sockets.
    Returns (success: bool, received_content: bytes).
    """
    port = _find_free_port()

    # Write source file to a temp location
    fd, src_path = tempfile.mkstemp(suffix=".bin")
    with os.fdopen(fd, "wb") as f:
        f.write(content)

    fd2, dst_path = tempfile.mkstemp(suffix="_recv.bin")
    os.close(fd2)
    os.unlink(dst_path)  # Receiver will create it

    errors = []

    def run_receiver():
        try:
            r = Receiver(
                port=port,
                output_path=dst_path,
                buffer_size=chunk_size,
                timeout=10.0,
                window_size=window_size,
            )
            r.run()
        except SystemExit:
            pass  # receiver calls sys.exit on error — that's fine for tests
        except Exception as e:
            errors.append(e)

    recv_thread = threading.Thread(target=run_receiver, daemon=True)
    recv_thread.start()
    time.sleep(0.15)  # Let receiver bind and start listening

    def run_sender():
        try:
            s = Sender(
                filepath=src_path,
                host="127.0.0.1",
                port=port,
                buffer_size=chunk_size,
                timeout=10.0,
                window_size=window_size,
            )
            s.run()
        except SystemExit:
            pass
        except Exception as e:
            errors.append(e)

    send_thread = threading.Thread(target=run_sender, daemon=True)
    send_thread.start()
    send_thread.join(timeout=30)
    recv_thread.join(timeout=5)

    success = os.path.exists(dst_path)
    received = b""
    if success:
        with open(dst_path, "rb") as f:
            received = f.read()

    # Cleanup
    os.unlink(src_path)
    if os.path.exists(dst_path):
        os.unlink(dst_path)

    if errors:
        raise errors[0]

    return success, received


class TestLoopbackTransfer(unittest.TestCase):
    """End-to-end loopback transfer tests."""

    def _assert_transfer(self, content: bytes, chunk_size=32768, window=8):
        success, received = _loopback_transfer(content, chunk_size, window)
        self.assertTrue(success, "Transfer did not complete")
        self.assertEqual(
            hashlib.sha256(received).digest(),
            hashlib.sha256(content).digest(),
            "SHA-256 mismatch after transfer",
        )

    def test_1kb(self):
        """Transfer 1 KB of random data."""
        self._assert_transfer(os.urandom(1024))

    def test_1mb(self):
        """Transfer 1 MB of random data."""
        self._assert_transfer(os.urandom(1024 ** 2))

    def test_10mb(self):
        """Transfer 10 MB of random data."""
        self._assert_transfer(os.urandom(10 * 1024 ** 2), chunk_size=65536, window=16)

    def test_exact_chunk_boundary(self):
        """File size exactly equal to chunk_size (1 chunk)."""
        self._assert_transfer(os.urandom(32768))

    def test_two_chunks(self):
        """File size is exactly 2 × chunk_size."""
        self._assert_transfer(os.urandom(32768 * 2))

    def test_small_chunk_size(self):
        """Transfer 512 KB with a tiny 1 KB chunk size."""
        self._assert_transfer(os.urandom(512 * 1024), chunk_size=1024, window=4)

    def test_text_file(self):
        """Transfer UTF-8 text content."""
        content = ("Hello, World!\n" * 5000).encode("utf-8")
        self._assert_transfer(content)

    @unittest.skipUnless(os.environ.get("FT_LARGE_TEST"), "Set FT_LARGE_TEST=1 to run")
    def test_1gb(self):
        """Transfer 1 GB (large test, disabled by default)."""
        self._assert_transfer(os.urandom(1024 ** 3), chunk_size=1024 * 1024, window=32)


# ══════════════════════════════════════════════════════════════════════════════
# Entry point
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("=" * 60)
    print("  File Transfer Tool — Test Suite")
    print("=" * 60)
    unittest.main(verbosity=2)
