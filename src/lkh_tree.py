"""Logical Key Hierarchy (LKH) Binary Tree for N=8 (height h=3) Group Key Management."""

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from src.crypto_utils import generate_aes256_key, key_fingerprint, wrap_key


@dataclass
class RekeyBlock:
    """A single encrypted key update block sent during LKH rekeying."""
    target_node_id: int
    encrypted_with_node_id: int
    bundle: Dict[str, str]

    def to_dict(self) -> Dict[str, object]:
        return {
            "target_node_id": self.target_node_id,
            "encrypted_with_node_id": self.encrypted_with_node_id,
            "bundle": self.bundle,
        }


class LKHTree:
    """
    Complete binary LKH tree with N=8 leaf slots (height h=3, degree d=2).

    1-indexed heap layout:
        Level 0 (Root):       1  (K0 — Group Traffic Encryption Key / TEK)
        Level 1 (KEKs):       2, 3
        Level 2 (KEKs):       4, 5, 6, 7
        Level 3 (Leaves):     8..15 (slot 0..7 -> Client_0..Client_7)
    """

    def __init__(self, num_leaves: int = 8) -> None:
        if num_leaves != 8:
            raise ValueError("This LKH simulator is configured for N=8 leaves (h=3).")
        self.num_leaves = num_leaves
        self.height = 3
        self.degree = 2
        self.total_nodes = 2 * num_leaves - 1  # 15 nodes (1..15)
        self.key_version = 1

        # node_id (1..15) -> 32-byte AES-256 key
        self.keys: Dict[int, bytes] = {
            node_id: generate_aes256_key()
            for node_id in range(1, self.total_nodes + 1)
        }
        # slot (0..7) -> client_id or None if vacant
        self.slots: Dict[int, Optional[str]] = {i: None for i in range(num_leaves)}

    @staticmethod
    def slot_to_leaf(slot: int) -> int:
        if not 0 <= slot < 8:
            raise ValueError(f"Slot out of range (0..7): {slot}")
        return 8 + slot

    @staticmethod
    def node_label(node_id: int) -> str:
        if node_id == 1:
            return "K0(Root)"
        if 2 <= node_id <= 7:
            return f"KEK_{node_id}"
        return f"K_leaf_{node_id - 8}"

    def path_to_root(self, leaf_id: int) -> List[int]:
        """Return [leaf_id, parent, grandparent, root] from leaf to root."""
        path = []
        curr = leaf_id
        while curr >= 1:
            path.append(curr)
            curr //= 2
        return path

    def ancestors_bottom_up(self, leaf_id: int) -> List[int]:
        """Return the h=3 ancestor nodes [parent, grandparent, root] bottom-up."""
        return self.path_to_root(leaf_id)[1:]

    @property
    def root_key(self) -> bytes:
        return self.keys[1]

    def get_client_slot(self, client_id: str) -> Optional[int]:
        for slot, cid in self.slots.items():
            if cid == client_id:
                return slot
        return None

    def get_keyring_for_slot(self, slot: int) -> Dict[int, bytes]:
        """Return all keys along the path from the client's leaf to the root."""
        leaf_id = self.slot_to_leaf(slot)
        return {nid: self.keys[nid] for nid in self.path_to_root(leaf_id)}

    def assign_initial_member(self, slot: int, client_id: str) -> Dict[int, bytes]:
        """Populate an initial group member before live Join/Leave events."""
        if self.slots[slot] is not None:
            raise ValueError(f"Slot {slot} already occupied by {self.slots[slot]}")
        self.slots[slot] = client_id
        return self.get_keyring_for_slot(slot)

    def join_member(
        self,
        client_id: str,
        preferred_slot: Optional[int] = None,
    ) -> Tuple[int, List[RekeyBlock], Dict[int, bytes]]:
        """
        Add a new member and perform LKH JOIN rekeying (O(log N) = h = 3 blocks).

        - Generates a fresh leaf key for the joining member.
        - Regenerates all h=3 ancestor keys along the path to root.
        - Produces h=3 multicast RekeyBlocks: each new ancestor key K_new is
          encrypted under its previous key K_old so existing members update in O(log N).
        - Returns (slot, multicast_blocks, unicast_keyring_for_new_member).
          The new member never receives old keys -> guarantees Forward Secrecy
          (cannot decrypt messages sent prior to joining).
        """
        if self.get_client_slot(client_id) is not None:
            raise ValueError(f"Client '{client_id}' is already in the group")

        if preferred_slot is not None:
            if self.slots[preferred_slot] is not None:
                raise ValueError(
                    f"Preferred slot {preferred_slot} is occupied by {self.slots[preferred_slot]}"
                )
            slot = preferred_slot
        else:
            vacant = [s for s, cid in self.slots.items() if cid is None]
            if not vacant:
                raise ValueError("LKH tree is full (N=8 slots occupied)")
            slot = vacant[0]

        leaf_id = self.slot_to_leaf(slot)
        self.slots[slot] = client_id
        self.keys[leaf_id] = generate_aes256_key()

        ancestors = self.ancestors_bottom_up(leaf_id)  # length h = 3
        multicast_blocks: List[RekeyBlock] = []

        self.key_version += 1
        for node_id in ancestors:
            old_key = self.keys[node_id]
            new_key = generate_aes256_key()
            bundle = wrap_key(
                old_key,
                new_key,
                context=f"JOIN:v{self.key_version}:node={node_id}",
            )
            multicast_blocks.append(
                RekeyBlock(
                    target_node_id=node_id,
                    encrypted_with_node_id=node_id,
                    bundle=bundle,
                )
            )
            self.keys[node_id] = new_key

        unicast_keyring = self.get_keyring_for_slot(slot)
        return slot, multicast_blocks, unicast_keyring

    def leave_member(self, client_id: str) -> Tuple[int, List[RekeyBlock]]:
        """
        Remove a member and perform LKH LEAVE rekeying (O(d * log N) <= d*h = 6 blocks).

        - Revokes the departing member's leaf key (replaces with a fresh unknown key).
        - Regenerates all h=3 ancestor keys bottom-up.
        - For each ancestor node v on the path, encrypts K_v_new under each of its
          d=2 children's current keys (producing d*h = 6 encrypted blocks; the block
          encrypted under the revoked leaf's fresh key is undecryptable by the
          departed client, ensuring Backward Secrecy).
        """
        slot = self.get_client_slot(client_id)
        if slot is None:
            raise ValueError(f"Client '{client_id}' is not in the group")

        leaf_id = self.slot_to_leaf(slot)
        self.slots[slot] = None
        # Replace departed leaf's key so the revoked client cannot decrypt anything
        self.keys[leaf_id] = generate_aes256_key()

        ancestors = self.ancestors_bottom_up(leaf_id)  # [parent, grandparent, root]
        multicast_blocks: List[RekeyBlock] = []

        self.key_version += 1
        for node_id in ancestors:
            new_key = generate_aes256_key()
            self.keys[node_id] = new_key

            left_child = 2 * node_id
            right_child = 2 * node_id + 1
            for child_id in (left_child, right_child):
                bundle = wrap_key(
                    self.keys[child_id],
                    new_key,
                    context=f"LEAVE:v{self.key_version}:node={node_id}:by={child_id}",
                )
                multicast_blocks.append(
                    RekeyBlock(
                        target_node_id=node_id,
                        encrypted_with_node_id=child_id,
                        bundle=bundle,
                    )
                )

        return slot, multicast_blocks

    def summary(self) -> str:
        active = [cid for cid in self.slots.values() if cid is not None]
        return (
            f"LKH(N={self.num_leaves}, h={self.height}, ver={self.key_version}, "
            f"K0={key_fingerprint(self.root_key)}, active={len(active)}/{self.num_leaves})"
        )
