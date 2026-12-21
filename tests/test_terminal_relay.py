import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from src.crypto.rsa_crypto import export_public_key, generate_keys, import_public_key
from src.interface.terminal_chat import RelayState, SecureRelayServer, TerminalClient, _unb64
from src.services.message_service import decrypt_envelope


class TestTLSRelayIntegration(unittest.TestCase):
    def test_two_clients_register_send_and_decrypt_over_tls(self):
        openssl = shutil.which("openssl")
        if openssl is None:
            self.skipTest("OpenSSL command is required to create an ephemeral TLS test certificate")

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cert = root / "server.crt"
            key = root / "server.key"
            subprocess.run([
                openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(cert), "-days", "1",
                "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
            ], check=True, capture_output=True)

            alice_private, alice_public = generate_keys()
            bob_private, bob_public = generate_keys()
            identity_dir = root / "app_data" / "identities"
            identity_dir.mkdir(parents=True)
            (identity_dir / "alice.public.pem").write_bytes(export_public_key(alice_public))
            (identity_dir / "bob.public.pem").write_bytes(export_public_key(bob_public))
            data_patch = patch("src.services.message_service.DATA_DIR", root / "app_data")
            data_patch.start()

            server = SecureRelayServer(
                ("127.0.0.1", 0), str(cert), str(key),
                state=RelayState(root / "relay_identities.json"),
            )
            server_thread = threading.Thread(target=server.serve_forever, daemon=True)
            server_thread.start()
            alice = bob = None
            try:
                host, port = server.server_address
                alice = TerminalClient("alice", alice_private, host, port, str(cert))
                bob = TerminalClient("bob", bob_private, host, port, str(cert))
                alice.close()
                alice = TerminalClient("alice", alice_private, host, port, str(cert))
                alice.send("bob", "TLS and end-to-end encryption work")

                envelope = bob.request({"op": "poll"})["messages"][0]
                sender_key = import_public_key(_unb64(
                    bob.request({"op": "key", "username": "alice"})["public_key"]
                ))
                message = decrypt_envelope("bob", bob_private, envelope, sender_key)
                self.assertEqual(message["body"], "TLS and end-to-end encryption work")
                self.assertTrue(message["verified"])
            finally:
                if bob is not None:
                    bob.close()
                if alice is not None:
                    alice.close()
                server.shutdown()
                server.server_close()
                server_thread.join(timeout=2)
                data_patch.stop()


if __name__ == "__main__":
    unittest.main()
