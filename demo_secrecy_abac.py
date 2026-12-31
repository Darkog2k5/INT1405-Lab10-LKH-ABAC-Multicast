"""Demo 2: Forward/Backward Secrecy Verification & ABAC Policy Engine Evaluation."""

import time

from src.crypto_utils import key_fingerprint
from src.key_controller import KeyControllerServer
from src.multicast_client import MulticastClient


def main() -> None:
    print("=== INT1405 Lab 10: Forward/Backward Secrecy & ABAC Policy Verification ===")
    server = KeyControllerServer(host="127.0.0.1", port=0, log_fn=None)
    port = server.start()

    clients = {}
    try:
        # Setup initial 7 clients (slot 3 vacant)
        for slot, cid, role in [
            (0, "Client_0", "Publisher"),
            (1, "Client_1", "Subscriber"),
            (2, "Client_2", "Subscriber"),
            (4, "Client_4", "Subscriber"),
            (5, "Client_5", "Subscriber"),
            (6, "Client_6", "Subscriber"),
            (7, "Client_7", "Subscriber"),
        ]:
            c = MulticastClient(cid, role=role, log_fn=None)
            c.connect("127.0.0.1", port, slot=slot, is_initial=True)
            clients[cid] = c

        # Capture pre-join message (ver=1)
        pre_join_res = clients["Client_0"].publish("TOP_SECRET_BEFORE_JOIN (v1)", current_time="09:00")
        pre_join_packet = pre_join_res["packet"]
        k0_v1 = key_fingerprint(server.lkh.root_key)

        # 1. Forward Secrecy test: Client_3 joins at ver=2 and tries to decrypt ver=1 packet
        c3 = MulticastClient("Client_3", role="Subscriber", log_fn=None)
        c3.connect("127.0.0.1", port, slot=3, is_initial=False)
        clients["Client_3"] = c3
        time.sleep(0.1)
        k0_v2 = key_fingerprint(server.lkh.root_key)

        ok_fs, msg_fs = c3.try_decrypt_packet(pre_join_packet)
        print("\n[CHECK 1 — FORWARD SECRECY (New Member Client_3)]")
        print(f"  Pre-join K0={k0_v1} -> Post-join K0={k0_v2}")
        print(f"  Client_3 decrypting pre-join packet -> ok={ok_fs} | {msg_fs}")

        # 2. Backward Secrecy test: Client_7 leaves at ver=3 and tries to decrypt ver=3 packet
        clients["Client_7"].leave()
        time.sleep(0.1)
        k0_v3 = key_fingerprint(server.lkh.root_key)

        post_leave_res = clients["Client_0"].publish("TOP_SECRET_AFTER_LEAVE (v3)", current_time="11:30")
        post_leave_packet = post_leave_res["packet"]
        ok_bs_c7, msg_bs_c7 = clients["Client_7"].try_decrypt_packet(post_leave_packet)
        ok_bs_c6, msg_bs_c6 = clients["Client_6"].try_decrypt_packet(post_leave_packet)
        print("\n[CHECK 2 — BACKWARD SECRECY (Revoked Member Client_7)]")
        print(f"  Pre-leave K0={k0_v2} -> Post-leave K0={k0_v3}")
        print(f"  Client_7 (revoked) decrypting v3 packet -> ok={ok_bs_c7} | {msg_bs_c7}")
        print(f"  Client_6 (active)  decrypting v3 packet -> ok={ok_bs_c6} | '{msg_bs_c6}'")

        # 3. ABAC Policy Engine evaluation
        print("\n[CHECK 3 — ABAC POLICY ENGINE]")
        print(f"  Policy: {server.abac.POLICY_EXPR}")
        test_cases = [
            ("Client_0", "Publisher", "10:30", "Valid Publisher during business hours"),
            ("Client_1", "Subscriber", "10:30", "Invalid Role (Subscriber)"),
            ("Client_0", "Publisher", "21:15", "Outside hours (after 18:00)"),
            ("Client_0", "Publisher", "06:45", "Outside hours (before 08:00)"),
        ]
        for cid, role, t_str, desc in test_cases:
            res = clients[cid].publish(f"Test payload ({desc})", current_time=t_str)
            detail = f"recipients={res['recipients']}" if res["status"] == "PASSED" else res["reason"]
            print(f"  {cid} (Role={role:<10}, Time={t_str}) -> {res['status']:<6} | {detail}")
    finally:
        for c in clients.values():
            c.close()
        server.stop()


if __name__ == "__main__":
    main()
