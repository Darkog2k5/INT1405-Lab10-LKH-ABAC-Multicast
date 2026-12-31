"""Demo 1: LKH Binary Tree (N=8, h=3) Join/Leave Rekeying & AES-256-GCM Multicast over TCP."""

import time

from src.crypto_utils import key_fingerprint
from src.key_controller import KeyControllerServer
from src.multicast_client import MulticastClient


def main() -> None:
    print("=== INT1405 Lab 10: LKH (N=8, h=3) Rekeying & AES-256-GCM Multicast ===")
    server = KeyControllerServer(host="127.0.0.1", port=0, log_fn=print)
    port = server.start()

    clients = {}
    try:
        # 1. Initialize 7 clients (slots 0,1,2,4,5,6,7); slot 3 vacant for live JOIN
        print("\n[STEP 1] Initializing 7 multicast clients over TCP sockets (slot 3 vacant)...")
        init_specs = [
            (0, "Client_0", "Publisher"),
            (1, "Client_1", "Subscriber"),
            (2, "Client_2", "Subscriber"),
            (4, "Client_4", "Subscriber"),
            (5, "Client_5", "Subscriber"),
            (6, "Client_6", "Subscriber"),
            (7, "Client_7", "Subscriber"),
        ]
        for slot, cid, role in init_specs:
            c = MulticastClient(cid, role=role, log_fn=None)
            c.connect("127.0.0.1", port, slot=slot, is_initial=True)
            clients[cid] = c
        print(f"[SYSTEM] 7 clients connected | Active K0={key_fingerprint(server.lkh.root_key)} (ver=1)")

        # 2. Live JOIN of Client_3 (h = 3 rekey blocks)
        print("\n[STEP 2] Live JOIN: Client_3 joins slot 3 (expected O(log N) = 3 rekey blocks)...")
        c3 = MulticastClient("Client_3", role="Subscriber", log_fn=None)
        c3.connect("127.0.0.1", port, slot=3, is_initial=False)
        clients["Client_3"] = c3
        time.sleep(0.15)
        k0_v2 = key_fingerprint(server.lkh.root_key)
        synced_v2 = sum(1 for c in clients.values() if c.root_key == server.lkh.root_key)
        print(f"[SYSTEM] After JOIN: {synced_v2}/8 clients synced to K0={k0_v2} (ver={server.lkh.key_version})")

        # 3. Publish AES-256-GCM multicast to all 8 members
        print("\n[STEP 3] Client_0 (Publisher) sends AES-256-GCM multicast at 10:30...")
        res1 = clients["Client_0"].publish("Alert #1: All 8 LKH members active!", current_time="10:30")
        time.sleep(0.15)
        ok_count_1 = sum(1 for c in clients.values() if c.received_messages and c.received_messages[-1]["ok"])
        print(
            f"[SYSTEM] Multicast #1 status={res1['status']} | "
            f"Decrypted OK by {ok_count_1}/8 clients | "
            f"Sample(Client_3)='{clients['Client_3'].received_messages[-1]['content']}'"
        )

        # 4. Live LEAVE of Client_7 (d * h = 2 * 3 = 6 rekey blocks)
        print("\n[STEP 4] Live LEAVE: Client_7 leaves slot 7 (expected d*h = 6 rekey blocks)...")
        clients["Client_7"].leave()
        time.sleep(0.15)
        remaining = [c for cid, c in clients.items() if cid != "Client_7"]
        k0_v3 = key_fingerprint(server.lkh.root_key)
        synced_v3 = sum(1 for c in remaining if c.root_key == server.lkh.root_key)
        print(f"[SYSTEM] After LEAVE: {synced_v3}/7 remaining clients synced to K0={k0_v3} (ver={server.lkh.key_version})")

        # 5. Publish post-leave AES-256-GCM multicast
        print("\n[STEP 5] Client_0 publishes post-leave secret at 14:00 (new K0)...")
        res2 = clients["Client_0"].publish("Alert #2: Post-leave confidential update.", current_time="14:00")
        time.sleep(0.15)
        ok_count_2 = sum(1 for c in remaining if c.received_messages and c.received_messages[-1]["ok"])
        print(
            f"[SYSTEM] Multicast #2 status={res2['status']} | "
            f"Decrypted OK by {ok_count_2}/7 remaining clients | "
            f"Client_7 excluded (stale K0={key_fingerprint(clients['Client_7'].root_key)})"
        )
    finally:
        for c in clients.values():
            c.close()
        server.stop()
    print("\n=== Demo 1 Completed Successfully ===")


if __name__ == "__main__":
    main()
