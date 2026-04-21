"""
protocol.py — Binary protocol definition for the File Transfer Tool.

Wire Format (Header):
  Offset  Size  Type       Field
  ------  ----  ---------  -----------------------------------------
  0       4     uint32     Magic number (0x46540001 = "FT\x00\x01")
  4       8     uint64     File size in bytes
  12      32    bytes      SHA-256 hash of the complete file
  44      4     uint32     Buffer/chunk size agreed upon by sender
  48      4     uint32     Window size (max unacknowledged chunks)
  52      2     uint16     Filename length (N)
  54      N     utf-8 str  Original filename (up to 255 bytes)
  54+N    1     uint8      Header terminator (0xFF)

After the header, the sender streams the file as a sequence of chunks.
Each chunk:
  [4 bytes: uint32 chunk_index] [buffer_size bytes: data]

The final chunk may be smaller than buffer_size.

Acknowledgment packets (receiver → sender):
  [4 bytes: uint32 chunk_index]   — ACK for that chunk

Final status byte (receiver → sender, after all data received):
  0x00 = success (SHA-256 matched)
  0x01 = failure (SHA-256 mismatch)
  0x02 = I/O error on receiver side
"""

import struct

# ── Constants ──────────────────────────────────────────────────────────────────
MAGIC = 0x46540001          # "FT" + version 1
HASH_SIZE = 32              # SHA-256 = 32 bytes
MAX_FILENAME_BYTES = 255

# Status bytes sent by receiver after final chunk
STATUS_OK       = 0x00
STATUS_HASH_ERR = 0x01
STATUS_IO_ERR   = 0x02

# ── Header packing/unpacking ───────────────────────────────────────────────────
# Fixed portion of the header (everything before the variable-length filename)
_FIXED_FMT = "!IQIB32sH"   # network byte order (big-endian)
# I  = uint32  magic
# Q  = uint64  file_size
# I  = uint32  chunk_size
# B  = uint8   (reserved/pad — keeps alignment clean)
# 32s= 32 bytes sha256_hash
# H  = uint16  filename_len

# Recalculate using named fields for clarity
_HDR_MAGIC_FMT    = "!I"   # 4 bytes
_HDR_FILESIZE_FMT = "!Q"   # 8 bytes
_HDR_HASH_FMT     = "32s"  # 32 bytes  (no endian prefix needed for raw bytes)
_HDR_CHUNK_FMT    = "!I"   # 4 bytes
_HDR_WINDOW_FMT   = "!I"   # 4 bytes
_HDR_FNAMELEN_FMT = "!H"   # 2 bytes
_HDR_TERM         = 0xFF   # 1 byte terminator

FIXED_HEADER_SIZE = 4 + 8 + 32 + 4 + 4 + 2  # = 54 bytes


def pack_header(file_size: int, sha256_hash: bytes, chunk_size: int,
                window_size: int, filename: str) -> bytes:
    """Serialize the protocol header to bytes."""
    fname_bytes = filename.encode("utf-8")[:MAX_FILENAME_BYTES]
    fname_len = len(fname_bytes)

    buf = bytearray()
    buf += struct.pack("!I", MAGIC)
    buf += struct.pack("!Q", file_size)
    buf += sha256_hash          # already 32 bytes
    buf += struct.pack("!I", chunk_size)
    buf += struct.pack("!I", window_size)
    buf += struct.pack("!H", fname_len)
    buf += fname_bytes
    buf += bytes([_HDR_TERM])
    return bytes(buf)


def unpack_header(data: bytes) -> dict:
    """
    Deserialize the protocol header from bytes.
    Returns a dict with keys: magic, file_size, sha256_hash,
                               chunk_size, window_size, filename.
    Raises ValueError on magic mismatch or malformed data.
    """
    offset = 0

    magic, = struct.unpack_from("!I", data, offset); offset += 4
    if magic != MAGIC:
        raise ValueError(f"Bad magic: 0x{magic:08X}, expected 0x{MAGIC:08X}")

    file_size, = struct.unpack_from("!Q", data, offset); offset += 8
    sha256_hash = data[offset:offset + 32]; offset += 32
    chunk_size, = struct.unpack_from("!I", data, offset); offset += 4
    window_size, = struct.unpack_from("!I", data, offset); offset += 4
    fname_len, = struct.unpack_from("!H", data, offset); offset += 2
    filename = data[offset:offset + fname_len].decode("utf-8"); offset += fname_len
    term = data[offset]; offset += 1

    if term != _HDR_TERM:
        raise ValueError(f"Missing header terminator, got 0x{term:02X}")

    return {
        "magic": magic,
        "file_size": file_size,
        "sha256_hash": sha256_hash,
        "chunk_size": chunk_size,
        "window_size": window_size,
        "filename": filename,
        "header_size": offset,
    }


# ── Chunk packet helpers ───────────────────────────────────────────────────────
CHUNK_INDEX_SIZE = 4   # uint32

def pack_chunk(index: int, data: bytes) -> bytes:
    """Prefix chunk data with its 4-byte index."""
    return struct.pack("!I", index) + data


def unpack_chunk_index(data: bytes) -> int:
    """Extract the chunk index from the first 4 bytes."""
    return struct.unpack("!I", data[:CHUNK_INDEX_SIZE])[0]


# ── ACK helpers ───────────────────────────────────────────────────────────────
ACK_SIZE = 4  # uint32

def pack_ack(chunk_index: int) -> bytes:
    return struct.pack("!I", chunk_index)


def unpack_ack(data: bytes) -> int:
    return struct.unpack("!I", data)[0]
