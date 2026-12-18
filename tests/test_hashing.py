import hashlib
import unittest

from src.crypto.hashing import calculate_hash, verify_integrity


class TestHashing(unittest.TestCase):
    def test_sha256_matches_standard_library(self):
        message = "Hello, secure communication"

        self.assertEqual(calculate_hash(message), hashlib.sha256(message.encode()).hexdigest())

    def test_integrity_accepts_original_message(self):
        message = "Integrity check"
        self.assertTrue(verify_integrity(message, calculate_hash(message)))

    def test_integrity_rejects_modified_message(self):
        original_hash = calculate_hash("Original")
        self.assertFalse(verify_integrity("Modified", original_hash))


if __name__ == "__main__":
    unittest.main()
