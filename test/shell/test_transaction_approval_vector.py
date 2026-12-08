import json
import subprocess
import unittest
from pathlib import Path


VECTOR = Path(__file__).resolve().parents[2] / "src/approvals/transaction-approval-v1.json"


def keccak(data):
    return subprocess.check_output(["cast", "keccak", data], text=True).strip()


class TransactionApprovalVector(unittest.TestCase):
    def test_v1_digests(self):
        tx = json.loads(VECTOR.read_text())
        # ABI words pad fixed bytes on the right and integers and addresses on the left.
        chain = tx["chainId"].to_bytes(32, "big")
        sender = int(tx["from"], 16).to_bytes(32, "big")
        recipient = int(tx["to"], 16).to_bytes(32, "big")
        value = int(tx["value"]).to_bytes(32, "big")
        tail = recipient + value + bytes.fromhex(keccak(tx["input"])[2:])
        for field, tag, prefix in (("exactDigest", b"EXACT_V1", chain + sender), ("openDigest", b"OPEN_V1", chain)):
            with self.subTest(field=field):
                encoded = tag.ljust(32, b"\0") + prefix + tail
                self.assertEqual(keccak("0x" + encoded.hex()), tx[field])


if __name__ == "__main__":
    unittest.main()
