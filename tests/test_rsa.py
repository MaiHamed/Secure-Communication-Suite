import unittest

from src.crypto.aes_cipher import generate_key
from src.crypto.rsa_crypto import (
    export_private_key,
    export_public_key,
    generate_keys,
    import_private_key,
    import_public_key,
    sign_message,
    unwrap_key,
    verify_signature,
    wrap_key,
)


class TestRSA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private_key, cls.public_key = generate_keys()

    def test_public_and_private_key_export_import(self):
        public_key = import_public_key(export_public_key(self.public_key))
        private_key = import_private_key(export_private_key(self.private_key))

        self.assertEqual(public_key.n, self.public_key.n)
        self.assertEqual(private_key.n, self.private_key.n)

    def test_wrap_and_unwrap_aes_key(self):
        key = generate_key()

        self.assertEqual(unwrap_key(wrap_key(key, self.public_key), self.private_key), key)

    def test_signature_verifies_for_original_message(self):
        message = "Secure message"
        signature = sign_message(message, self.private_key)

        self.assertTrue(verify_signature(message, signature, self.public_key))

    def test_signature_fails_for_modified_message(self):
        signature = sign_message("Original", self.private_key)

        self.assertFalse(verify_signature("Modified", signature, self.public_key))


if __name__ == "__main__":
    unittest.main()
