"""TCP Multicast Client maintaining its LKH path keyring and decrypting AES-256-GCM."""

import base64
import socket
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.crypto_utils import InvalidTag, decrypt_aes_gcm, key_fingerprint, unwrap_key
from src.protocol import recv_json, send_json


class MulticastClient:
    """
    A multicast group member connected to KeyControllerServer over TCP.

    Holds only the h+1 = 4 keys along its leaf-to-root path in the LKH tree.
    """

    def __init__(
        self,
        client_id: str,
        role: str = "Subscriber",
        log_fn: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.client_id = client_id
        self.role = role
        self.log_fn = log_fn

        self.slot: Optional[int] = None
        self.leaf_id: Optional[int] = None
        self.key_version: int = 0
        self.keyring: Dict[int, bytes] = {}
        self.received_messages: List[Dict[str, Any]] = []
        self.rekey_events: List[Dict[str, Any]] = []

        self._sock: Optional[socket.socket] = None
        self._send_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._recv_thread: Optional[threading.Thread] = None
        self._running = False

        self._registered_evt = threading.Event()
        self._left_evt = threading.Event()
        self._publish_evt = threading.Event()
        self._last_publish_result: Optional[Dict[str, Any]] = None
        self._last_register_info: Optional[Dict[str, Any]] = None
        self._last_leave_info: Optional[Dict[str, Any]] = None

    def _log(self, msg: str) -> None:
        if self.log_fn is not None:
            self.log_fn(msg)

    @property
    def root_key(self) -> Optional[bytes]:
        with self._state_lock:
            return self.keyring.get(1)

    def connect(
        self,
        host: str,
        port: int,
        slot: Optional[int] = None,
        is_initial: bool = False,
        timeout: float = 5.0,
    ) -> Dict[str, Any]:
        """Connect to KeyControllerServer and register (initial or live JOIN)."""
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.connect((host, port))
        self._running = True
        self._registered_evt.clear()

        self._recv_thread = threading.Thread(
            target=self._recv_loop,
            name=f"Client-{self.client_id}",
            daemon=True,
        )
        self._recv_thread.start()

        with self._send_lock:
            send_json(
                self._sock,
                {
                    "type": "REGISTER",
                    "client_id": self.client_id,
                    "role": self.role,
                    "slot": slot,
                    "is_initial": is_initial,
                },
            )

        if not self._registered_evt.wait(timeout=timeout):
            raise TimeoutError(f"{self.client_id} timed out waiting for REGISTERED")
        assert self._last_register_info is not None
        return self._last_register_info

    def leave(self, timeout: float = 5.0) -> Dict[str, Any]:
        """Send LEAVE request to KeyControllerServer and disconnect."""
        if self._sock is None:
            raise RuntimeError(f"{self.client_id} is not connected")
        self._left_evt.clear()
        with self._send_lock:
            send_json(self._sock, {"type": "LEAVE", "client_id": self.client_id})
        if not self._left_evt.wait(timeout=timeout):
            raise TimeoutError(f"{self.client_id} timed out waiting for LEFT")
        self.close()
        assert self._last_leave_info is not None
        return self._last_leave_info

    def publish(
        self,
        payload: str,
        current_time: str = "10:30",
        timeout: float = 5.0,
    ) -> Dict[str, Any]:
        """Request to publish a multicast message (subject to ABAC policy)."""
        if self._sock is None:
            raise RuntimeError(f"{self.client_id} is not connected")
        self._publish_evt.clear()
        with self._send_lock:
            send_json(
                self._sock,
                {
                    "type": "PUBLISH",
                    "client_id": self.client_id,
                    "role": self.role,
                    "current_time": current_time,
                    "payload": payload,
                },
            )
        if not self._publish_evt.wait(timeout=timeout):
            raise TimeoutError(f"{self.client_id} timed out waiting for PUBLISH_RESULT")
        assert self._last_publish_result is not None
        return self._last_publish_result

    def try_decrypt_packet(self, packet: Dict[str, Any]) -> Tuple[bool, str]:
        """
        Attempt to decrypt an AES-256-GCM multicast packet using this client's K0.
        Used both for live delivery and for Forward/Backward Secrecy verification.
        """
        k0 = self.root_key
        if k0 is None:
            return False, "No root key K0 in keyring"
        try:
            plaintext = decrypt_aes_gcm(k0, packet["bundle"]).decode("utf-8")
            return True, plaintext
        except InvalidTag:
            return False, "InvalidTag (AES-256-GCM authentication failed — unauthorized key)"

    def close(self) -> None:
        self._running = False
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._recv_thread is not None and self._recv_thread.is_alive():
            self._recv_thread.join(timeout=1.5)

    def _recv_loop(self) -> None:
        assert self._sock is not None
        while self._running:
            try:
                msg = recv_json(self._sock)
            except OSError:
                break
            if msg is None:
                break
            msg_type = msg.get("type")
            if msg_type == "REGISTERED":
                self._on_registered(msg)
            elif msg_type == "REKEY":
                self._on_rekey(msg)
            elif msg_type == "MULTICAST":
                self._on_multicast(msg)
            elif msg_type == "PUBLISH_RESULT":
                self._last_publish_result = msg
                self._publish_evt.set()
            elif msg_type == "LEFT":
                self._last_leave_info = msg
                self._left_evt.set()

    def _on_registered(self, msg: Dict[str, Any]) -> None:
        with self._state_lock:
            self.slot = msg["slot"]
            self.leaf_id = msg["leaf_id"]
            self.key_version = msg["key_version"]
            self.keyring = {
                int(nid): base64.b64decode(b64k)
                for nid, b64k in msg["keyring"].items()
            }
            self._last_register_info = msg
        self._registered_evt.set()

    def _on_rekey(self, msg: Dict[str, Any]) -> None:
        updated_nodes: List[int] = []
        with self._state_lock:
            # Blocks are ordered bottom-up so updated child KEKs are available
            # immediately for unwrapping higher ancestor KEKs up to K0.
            for blk in msg["blocks"]:
                enc_nid = int(blk["encrypted_with_node_id"])
                target_nid = int(blk["target_node_id"])
                if enc_nid in self.keyring:
                    try:
                        new_key = unwrap_key(self.keyring[enc_nid], blk["bundle"])
                        self.keyring[target_nid] = new_key
                        updated_nodes.append(target_nid)
                    except InvalidTag:
                        pass
            if updated_nodes:
                self.key_version = msg["key_version"]
            self.rekey_events.append(
                {
                    "event": msg["event"],
                    "subject": msg["subject"],
                    "key_version": msg["key_version"],
                    "updated_nodes": updated_nodes,
                }
            )
            k0_fp = key_fingerprint(self.keyring[1]) if 1 in self.keyring else "NONE"
        self._log(
            f"[{self.client_id}] Applied REKEY({msg['event']} {msg['subject']}) -> "
            f"updated={updated_nodes}, K0={k0_fp}"
        )

    def _on_multicast(self, msg: Dict[str, Any]) -> None:
        ok, content = self.try_decrypt_packet(msg)
        with self._state_lock:
            self.received_messages.append(
                {
                    "sender": msg["sender"],
                    "key_version": msg["key_version"],
                    "ok": ok,
                    "content": content,
                }
            )
        status = "DECRYPTED" if ok else "FAILED"
        self._log(f"[{self.client_id}] MULTICAST {status}: {content}")
