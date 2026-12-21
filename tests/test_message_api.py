import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from src.crypto.rsa_crypto import generate_keys, export_public_key
from src.services.message_service import create_message_package
from src.services.secure_transport import create_app


class TestMessageAPI(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # Generate test identities once to avoid unnecessary key generation.
        cls.private_keys = {}
        cls.public_keys = {}

        for username in ("alice", "bob"):
            private_key, public_key = generate_keys()

            cls.private_keys[username] = private_key
            cls.public_keys[username] = public_key

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.app = create_app({
            "TESTING": True,
            "DATA_DIR": self.temp_dir.name
        })

        self.client = self.app.test_client()

        self.tokens = {
            "alice": self.login_user("alice"),
            "bob": self.login_user("bob")
        }

        # Publish both users' public keys.
        for username in ("alice", "bob"):
            response = self.client.post(
                "/api/keys/public",
                json={
                    "public_key": export_public_key(
                        self.public_keys[username]
                    ).decode("ascii")
                },
                headers=self.headers(username)
            )

            self.assertEqual(response.status_code, 201)

    def tearDown(self):
        self.temp_dir.cleanup()

    def login_user(self, username):
        register = self.client.post(
            "/api/register",
            json={
                "username": username,
                "password": "test_password"
            }
        )

        self.assertEqual(register.status_code, 201)

        response = self.client.post(
            "/api/login",
            json={
                "username": username,
                "password": "test_password"
            }
        )

        self.assertEqual(response.status_code, 200)

        return response.get_json()["token"]

    def headers(self, username):
        return {
            "Authorization": f"Bearer {self.tokens[username]}"
        }

    def create_package(
        self,
        message="Hello Bob!",
        sender="alice",
        recipient="bob"
    ):
        return create_message_package(
            message,
            sender,
            recipient,
            self.private_keys[sender],
            self.public_keys[recipient]
        )

    def send_package(self, package, username="alice"):
        return self.client.post(
            "/api/messages",
            json=package,
            headers=self.headers(username)
        )

    def test_send_encrypted_message(self):
        package = self.create_package()

        response = self.send_package(package)

        self.assertEqual(response.status_code, 201)
        self.assertIn("message_id", response.get_json())

    def test_unauthenticated_send_rejected(self):
        package = self.create_package()

        response = self.client.post(
            "/api/messages",
            json={"package": package}
        )

        self.assertEqual(response.status_code, 401)

    def test_sender_must_match_authenticated_user(self):
        package = self.create_package(
            sender="bob",
            recipient="alice"
        )

        response = self.send_package(package, username="alice")

        self.assertEqual(response.status_code, 403)

    def test_missing_recipient_public_key_rejected(self):
        with closing(
            sqlite3.connect(self.app.config["SESSION_DATABASE"])
        ) as connection, connection:
            connection.execute(
                "DELETE FROM public_keys WHERE username = ?",
                ("bob",)
            )

        package = self.create_package()

        response = self.send_package(package)

        self.assertEqual(response.status_code, 404)

    def test_inbox_requires_authentication(self):
        response = self.client.get("/api/messages/inbox")

        self.assertEqual(response.status_code, 401)

    def test_inbox_only_returns_recipient_messages(self):
        # Alice sends a message to Bob.
        alice_package = self.create_package(
            message="Message for Bob",
            sender="alice",
            recipient="bob"
        )

        alice_response = self.send_package(
            alice_package,
            username="alice"
        )

        self.assertEqual(alice_response.status_code, 201)

        # Bob sends a message to Alice.
        bob_package = self.create_package(
            message="Message for Alice",
            sender="bob",
            recipient="alice"
        )

        bob_response = self.send_package(
            bob_package,
            username="bob"
        )

        self.assertEqual(bob_response.status_code, 201)

        # Each user should receive only their own message.
        alice_inbox = self.client.get(
            "/api/messages/inbox",
            headers=self.headers("alice")
        )

        bob_inbox = self.client.get(
            "/api/messages/inbox",
            headers=self.headers("bob")
        )

        self.assertEqual(alice_inbox.status_code, 200)
        self.assertEqual(bob_inbox.status_code, 200)

        alice_messages = alice_inbox.get_json()["messages"]
        bob_messages = bob_inbox.get_json()["messages"]

        self.assertEqual(len(alice_messages), 1)
        self.assertEqual(len(bob_messages), 1)

        self.assertEqual(alice_messages[0]["sender"], "bob")
        self.assertEqual(bob_messages[0]["sender"], "alice")

    def test_only_recipient_can_acknowledge_message(self):
        package = self.create_package()

        send_response = self.send_package(package)

        self.assertEqual(send_response.status_code, 201)

        message_id = send_response.get_json()["message_id"]

        # Alice is the sender, not the recipient.
        alice_ack = self.client.post(
            f"/api/messages/{message_id}/ack",
            headers=self.headers("alice")
        )

        self.assertEqual(alice_ack.status_code, 404)

        # Bob is the recipient.
        bob_ack = self.client.post(
            f"/api/messages/{message_id}/ack",
            headers=self.headers("bob")
        )

        self.assertEqual(bob_ack.status_code, 200)

        # Acknowledged messages should disappear from Bob's inbox.
        inbox = self.client.get(
            "/api/messages/inbox",
            headers=self.headers("bob")
        )

        self.assertEqual(inbox.status_code, 200)
        self.assertEqual(inbox.get_json()["messages"], [])

    def test_server_does_not_store_plaintext(self):
        secret_message = "This is a confidential test message."

        package = self.create_package(message=secret_message)

        response = self.send_package(package)

        self.assertEqual(response.status_code, 201)

        with closing(
            sqlite3.connect(self.app.config["SESSION_DATABASE"])
        ) as connection:
            row = connection.execute(
                """
                SELECT package_json
                FROM messages
                WHERE id = ?
                """,
                (response.get_json()["message_id"],)
            ).fetchone()

        self.assertIsNotNone(row)

        stored_package = row[0]

        self.assertNotIn(secret_message, stored_package)

        # The stored content should remain an encrypted package.
        decoded_package = json.loads(stored_package)

        self.assertIn("ciphertext", decoded_package)
        self.assertIn("encrypted_key", decoded_package)
        self.assertIn("signature", decoded_package)

    def test_incomplete_package_rejected(self):
        package = self.create_package()

        del package["signature"]

        response = self.send_package(package)

        self.assertEqual(response.status_code, 400)

    def test_cannot_send_message_to_self(self):
        package = {
            "version": 1,
            "sender": "alice",
            "recipient": "alice",
            "encrypted_key": "test",
            "nonce": "test",
            "ciphertext": "test",
            "tag": "test",
            "signature": "test"
        }

        response = self.send_package(package)

        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
