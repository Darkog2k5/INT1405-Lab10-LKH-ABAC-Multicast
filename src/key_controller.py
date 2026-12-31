"""TCP Key Controller Server managing LKH tree, ABAC policy, and AES-256-GCM multicast."""

import base64
import socket
import threading
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from src.abac_policy import ABACPolicyEngine
from src.crypto_utils import encrypt_aes_gcm, key_fingerprint
from src.lkh_tree import LKHTree
from src.protocol import recv_json, send_json


@dataclass
class ConnectedClient:
    client_id: str
    role: str
    slot: int
    sock: socket.socket
    send_lock: threading.Lock


class KeyControllerServer:
    """
    Central Key Controller / Multicast Coordinator over real TCP sockets.

    Responsibilities:
      1. Maintain the N=8 (h=3) LKH binary tree and perform O(log N) Join/Leave rekeying.
      2. Enforce ABAC policy before authorizing any multicast publish request.
      3. Encrypt authorized multicast payloads with AES-256-GCM under root key K0
         and deliver them to all active group members.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        log_fn: Optional[Callable[[str], None]] = print,
    ) -> None:
        self.host = host
        self.port = port
        self.log_fn = log_fn
        self.lkh = LKHTree(num_leaves=8)
        self.abac = ABACPolicyEngine()

        self._lock = threading.RLock()
        self._clients: Dict[str, ConnectedClient] = {}
        self._server_sock: Optional[socket.socket] = None
        self._accept_thread: Optional[threading.Thread] = None
        self._running = False
        self.multicast_history: List[Dict[str, Any]] = []

    def _log(self, message: str) -> None:
        if self.log_fn is not None:
            self.log_fn(message)

    def start(self) -> int:
        """Bind and start listening on TCP socket. Returns bound port."""
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self.host, self.port))
        self._server_sock.listen(16)
        self._server_sock.settimeout(0.2)
        self.port = self._server_sock.getsockname()[1]
        self._running = True

        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            name="KeyController-Accept",
            daemon=True,
        )
        self._accept_thread.start()
        self._log(
            f"[KEY_SERVER] Started on {self.host}:{self.port} | {self.lkh.summary()}"
        )
        return self.port

    def stop(self) -> None:
        """Stop the server and close all client sockets."""
        self._running = False
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
        with self._lock:
            clients = list(self._clients.values())
            self._clients.clear()
        for c in clients:
            try:
                c.sock.close()
            except OSError:
                pass
        if self._accept_thread is not None and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=2.0)

    def _accept_loop(self) -> None:
        assert self._server_sock is not None
        while self._running:
            try:
                conn, _addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(
                target=self._handle_connection,
                args=(conn,),
                daemon=True,
            )
            t.start()

    @staticmethod
    def _send_to_client(client: ConnectedClient, msg: Dict[str, Any]) -> bool:
        with client.send_lock:
            try:
                send_json(client.sock, msg)
                return True
            except OSError:
                return False

    @staticmethod
    def _encode_keyring(keyring: Dict[int, bytes]) -> Dict[str, str]:
        return {
            str(nid): base64.b64encode(key).decode("ascii")
            for nid, key in keyring.items()
        }

    def _handle_connection(self, conn: socket.socket) -> None:
        client_id: Optional[str] = None
        send_lock = threading.Lock()
        try:
            while self._running:
                msg = recv_json(conn)
                if msg is None:
                    break
                msg_type = msg.get("type")
                if msg_type == "REGISTER":
                    client_id = self._handle_register(conn, send_lock, msg)
                elif msg_type == "LEAVE":
                    self._handle_leave(msg.get("client_id") or client_id)
                elif msg_type == "PUBLISH":
                    self._handle_publish(conn, send_lock, msg)
                else:
                    with send_lock:
                        send_json(conn, {"type": "ERROR", "reason": f"Unknown type: {msg_type}"})
        except (OSError, ValueError):
            pass
        finally:
            if client_id is not None:
                with self._lock:
                    existing = self._clients.get(client_id)
                    if existing is not None and existing.sock is conn:
                        self._clients.pop(client_id, None)
            try:
                conn.close()
            except OSError:
                pass

    def _handle_register(
        self,
        conn: socket.socket,
        send_lock: threading.Lock,
        msg: Dict[str, Any],
    ) -> Optional[str]:
        client_id = msg["client_id"]
        role = msg.get("role", "Subscriber")
        preferred_slot = msg.get("slot")
        is_initial = bool(msg.get("is_initial", False))

        with self._lock:
            if is_initial:
                if preferred_slot is None:
                    vacant = [s for s, cid in self.lkh.slots.items() if cid is None]
                    preferred_slot = vacant[0]
                keyring = self.lkh.assign_initial_member(preferred_slot, client_id)
                slot = preferred_slot
                client = ConnectedClient(client_id, role, slot, conn, send_lock)
                self._clients[client_id] = client
                self._send_to_client(
                    client,
                    {
                        "type": "REGISTERED",
                        "client_id": client_id,
                        "slot": slot,
                        "leaf_id": self.lkh.slot_to_leaf(slot),
                        "key_version": self.lkh.key_version,
                        "keyring": self._encode_keyring(keyring),
                    },
                )
                self._log(
                    f"[KEY_SERVER] Init {client_id} (Role={role}) -> slot={slot}, "
                    f"leaf={self.lkh.slot_to_leaf(slot)}, K0={key_fingerprint(self.lkh.root_key)}"
                )
                return client_id

            # Live JOIN with LKH O(log N) rekeying (h=3 blocks)
            old_k0_fp = key_fingerprint(self.lkh.root_key)
            existing_clients = list(self._clients.values())
            slot, blocks, unicast_keyring = self.lkh.join_member(
                client_id, preferred_slot=preferred_slot
            )
            new_k0_fp = key_fingerprint(self.lkh.root_key)

            rekey_msg = {
                "type": "REKEY",
                "event": "JOIN",
                "subject": client_id,
                "key_version": self.lkh.key_version,
                "blocks": [b.to_dict() for b in blocks],
            }
            for ec in existing_clients:
                self._send_to_client(ec, rekey_msg)

            client = ConnectedClient(client_id, role, slot, conn, send_lock)
            self._clients[client_id] = client
            self._send_to_client(
                client,
                {
                    "type": "REGISTERED",
                    "client_id": client_id,
                    "slot": slot,
                    "leaf_id": self.lkh.slot_to_leaf(slot),
                    "key_version": self.lkh.key_version,
                    "rekey_blocks_count": len(blocks),
                    "keyring": self._encode_keyring(unicast_keyring),
                },
            )
            self._log(
                f"[LKH_JOIN] {client_id} joined slot={slot} (Role={role}) | "
                f"Rekey blocks={len(blocks)} (h={self.lkh.height}) | "
                f"K0: {old_k0_fp} -> {new_k0_fp} (ver={self.lkh.key_version})"
            )
            return client_id

    def _handle_leave(self, client_id: Optional[str]) -> None:
        if not client_id:
            return
        with self._lock:
            departing = self._clients.pop(client_id, None)
            if self.lkh.get_client_slot(client_id) is None:
                return
            old_k0_fp = key_fingerprint(self.lkh.root_key)
            slot, blocks = self.lkh.leave_member(client_id)
            new_k0_fp = key_fingerprint(self.lkh.root_key)

            rekey_msg = {
                "type": "REKEY",
                "event": "LEAVE",
                "subject": client_id,
                "key_version": self.lkh.key_version,
                "blocks": [b.to_dict() for b in blocks],
            }
            for remaining in list(self._clients.values()):
                self._send_to_client(remaining, rekey_msg)

            if departing is not None:
                self._send_to_client(
                    departing,
                    {
                        "type": "LEFT",
                        "client_id": client_id,
                        "slot": slot,
                        "key_version": self.lkh.key_version,
                        "rekey_blocks_count": len(blocks),
                    },
                )
            self._log(
                f"[LKH_LEAVE] {client_id} left slot={slot} | "
                f"Rekey blocks={len(blocks)} (d*h={self.lkh.degree}*{self.lkh.height}) | "
                f"K0: {old_k0_fp} -> {new_k0_fp} (ver={self.lkh.key_version})"
            )

    def _handle_publish(
        self,
        conn: socket.socket,
        send_lock: threading.Lock,
        msg: Dict[str, Any],
    ) -> None:
        sender_id = msg["client_id"]
        role = msg.get("role", "Subscriber")
        current_time = msg.get("current_time", "10:00")
        payload_text = msg["payload"]

        allowed, reason = self.abac.check_publish(sender_id, role, current_time)
        if not allowed:
            self._log(
                f"[ABAC] DENIED publish from {sender_id} (Role={role}, Time={current_time}) -> {reason}"
            )
            with send_lock:
                send_json(
                    conn,
                    {
                        "type": "PUBLISH_RESULT",
                        "status": "DENIED",
                        "reason": reason,
                    },
                )
            return

        with self._lock:
            key_ver = self.lkh.key_version
            k0 = self.lkh.root_key
            aad = f"sender={sender_id}|ver={key_ver}|time={current_time}".encode("utf-8")
            bundle = encrypt_aes_gcm(k0, payload_text.encode("utf-8"), aad=aad)
            mcast_packet = {
                "type": "MULTICAST",
                "sender": sender_id,
                "key_version": key_ver,
                "time": current_time,
                "bundle": bundle,
            }
            self.multicast_history.append(mcast_packet)

            recipients = list(self._clients.values())
            for rc in recipients:
                self._send_to_client(rc, mcast_packet)

            self._log(
                f"[ABAC] PASSED publish from {sender_id} (Role={role}, Time={current_time}) | "
                f"AES-256-GCM K0={key_fingerprint(k0)} (ver={key_ver}) -> {len(recipients)} clients"
            )
            with send_lock:
                send_json(
                    conn,
                    {
                        "type": "PUBLISH_RESULT",
                        "status": "PASSED",
                        "key_version": key_ver,
                        "k0_fingerprint": key_fingerprint(k0),
                        "recipients": len(recipients),
                        "packet": mcast_packet,
                    },
                )
