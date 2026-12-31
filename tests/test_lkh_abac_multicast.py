"""Unit and integration tests for INT1405 Lab 10 (LKH + AES-256-GCM + ABAC + TCP)."""

import time
import unittest

from src.abac_policy import ABACPolicyEngine
from src.crypto_utils import (
    InvalidTag,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    generate_aes256_key,
)
from src.key_controller import KeyControllerServer
from src.lkh_tree import LKHTree
from src.multicast_client import MulticastClient


class TestCryptoUtils(unittest.TestCase):
    def test_aes256_gcm_roundtrip_and_tamper_detection(self) -> None:
        key = generate_aes256_key()
        wrong_key = generate_aes256_key()
        aad = b"sender=Client_0|ver=1"
        bundle = encrypt_aes_gcm(key, b"Secret multicast payload", aad=aad)

        self.assertEqual(decrypt_aes_gcm(key, bundle), b"Secret multicast payload")
        with self.assertRaises(InvalidTag):
            decrypt_aes_gcm(wrong_key, bundle)

        tampered = dict(bundle)
        tampered["ciphertext"] = "A" + bundle["ciphertext"][1:]
        with self.assertRaises(Exception):
            decrypt_aes_gcm(key, tampered)


class TestLKHTree(unittest.TestCase):
    def test_join_and_leave_block_counts(self) -> None:
        tree = LKHTree(num_leaves=8)
        for s in [0, 1, 2, 4, 5, 6, 7]:
            tree.assign_initial_member(s, f"Client_{s}")

        old_k0 = tree.root_key
        slot, join_blocks, new_keyring = tree.join_member("Client_3", preferred_slot=3)
        self.assertEqual(slot, 3)
        self.assertEqual(len(join_blocks), 3)  # h = 3
        self.assertNotEqual(tree.root_key, old_k0)
        self.assertEqual(new_keyring[1], tree.root_key)

        k0_before_leave = tree.root_key
        left_slot, leave_blocks = tree.leave_member("Client_7")
        self.assertEqual(left_slot, 7)
        self.assertEqual(len(leave_blocks), 6)  # d * h = 2 * 3 = 6
        self.assertNotEqual(tree.root_key, k0_before_leave)


class TestABACPolicy(unittest.TestCase):
    def test_abac_rules_and_boundaries(self) -> None:
        engine = ABACPolicyEngine()
        self.assertTrue(engine.check_publish("Client_0", "Publisher", "08:00")[0])
        self.assertTrue(engine.check_publish("Client_0", "Publisher", "12:00")[0])
        self.assertTrue(engine.check_publish("Client_0", "Publisher", "18:00")[0])
        self.assertFalse(engine.check_publish("Client_1", "Subscriber", "10:30")[0])
        self.assertFalse(engine.check_publish("Client_0", "Publisher", "07:59")[0])
        self.assertFalse(engine.check_publish("Client_0", "Publisher", "18:01")[0])
        self.assertFalse(engine.check_publish("Client_0", "Publisher", "bad-time")[0])


class TestSocketIntegration(unittest.TestCase):
    def test_end_to_end_lkh_secrecy_and_abac_over_tcp(self) -> None:
        server = KeyControllerServer(host="127.0.0.1", port=0, log_fn=None)
        port = server.start()
        clients = {}
        try:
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

            # Pre-join message
            res_v1 = clients["Client_0"].publish("Message v1", current_time="09:00")
            self.assertEqual(res_v1["status"], "PASSED")

            # Live JOIN of Client_3 -> Forward Secrecy
            c3 = MulticastClient("Client_3", role="Subscriber", log_fn=None)
            c3.connect("127.0.0.1", port, slot=3, is_initial=False)
            clients["Client_3"] = c3
            time.sleep(0.1)

            for c in clients.values():
                self.assertEqual(c.root_key, server.lkh.root_key)
            ok_fs, _ = c3.try_decrypt_packet(res_v1["packet"])
            self.assertFalse(ok_fs)

            # Live LEAVE of Client_7 -> Backward Secrecy
            clients["Client_7"].leave()
            time.sleep(0.1)
            res_v3 = clients["Client_0"].publish("Message v3", current_time="15:00")
            self.assertEqual(res_v3["status"], "PASSED")
            time.sleep(0.1)

            ok_bs_revoked, _ = clients["Client_7"].try_decrypt_packet(res_v3["packet"])
            self.assertFalse(ok_bs_revoked)
            ok_bs_active, pt = clients["Client_6"].try_decrypt_packet(res_v3["packet"])
            self.assertTrue(ok_bs_active)
            self.assertEqual(pt, "Message v3")

            # ABAC DENIED cases over TCP
            denied_role = clients["Client_1"].publish("Unauthorized", current_time="10:30")
            self.assertEqual(denied_role["status"], "DENIED")
            denied_time = clients["Client_0"].publish("Too late", current_time="20:00")
            self.assertEqual(denied_time["status"], "DENIED")
        finally:
            for c in clients.values():
                c.close()
            server.stop()


if __name__ == "__main__":
    unittest.main()
