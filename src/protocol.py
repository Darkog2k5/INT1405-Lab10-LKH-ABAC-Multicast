"""Length-prefixed JSON framing over TCP sockets."""

import json
import socket
import struct
from typing import Any, Dict, Optional

HEADER_FMT = "!I"
HEADER_SIZE = struct.calcsize(HEADER_FMT)
MAX_MESSAGE_BYTES = 4 * 1024 * 1024  # 4 MiB safety limit


def send_json(sock: socket.socket, payload: Dict[str, Any]) -> None:
    """Serialize payload as UTF-8 JSON and send with a 4-byte length prefix."""
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    header = struct.pack(HEADER_FMT, len(raw))
    sock.sendall(header + raw)


def _recv_exact(sock: socket.socket, length: int) -> Optional[bytes]:
    chunks = []
    remaining = length
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_json(sock: socket.socket) -> Optional[Dict[str, Any]]:
    """Receive a length-prefixed JSON message, or return None on clean EOF."""
    header = _recv_exact(sock, HEADER_SIZE)
    if header is None:
        return None
    (length,) = struct.unpack(HEADER_FMT, header)
    if length > MAX_MESSAGE_BYTES:
        raise ValueError(f"Message too large: {length} bytes")
    body = _recv_exact(sock, length)
    if body is None:
        return None
    return json.loads(body.decode("utf-8"))
