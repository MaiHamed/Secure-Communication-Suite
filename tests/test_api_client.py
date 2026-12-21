import unittest
from unittest.mock import Mock, patch

from src.services.api_client import APIClient, APIError


class TestAPIClientMessages(unittest.TestCase):

    def setUp(self):
        self.client = APIClient()
        # Simulate a logged-in user.
        self.client.token = "test-session-token"

    def tearDown(self):
        self.client.close()

    @staticmethod
    def make_response(data, status_code=200):
        response = Mock()
        response.ok = 200 <= status_code < 300
        response.status_code = status_code
        response.json.return_value = data
        return response

    def test_send_message(self):
        package = {
            "version": 1,
            "sender": "alice",
            "recipient": "bob",
            "encrypted_key": "encrypted-key",
            "nonce": "nonce",
            "ciphertext": "ciphertext",
            "tag": "tag",
            "signature": "signature"
        }

        response = self.make_response(
            {"message": "Message sent.", "message_id": 1},
            201
        )

        with patch.object(
            self.client.session,
            "request",
            return_value=response
        ) as mock_request:

            result = self.client.send_message(package)

        self.assertEqual(result["message_id"], 1)

        mock_request.assert_called_once()
        args, kwargs = mock_request.call_args

        self.assertEqual(args[0], "POST")
        self.assertEqual(args[1], "http://127.0.0.1:5000/api/messages")
        self.assertEqual(kwargs["json"], package)
        self.assertEqual(
            kwargs["headers"]["Authorization"],
            "Bearer test-session-token"
        )

    def test_send_message_rejects_invalid_package(self):
        with self.assertRaises(APIError):
            self.client.send_message({})

        with self.assertRaises(APIError):
            self.client.send_message("not a package")

    def test_receive_messages(self):
        messages = {
            "messages": [
                {
                    "message_id": 1,
                    "sender": "alice",
                    "package": {"ciphertext": "encrypted-data"}
                }
            ]
        }

        response = self.make_response(messages)

        with patch.object(
            self.client.session,
            "request",
            return_value=response
        ) as mock_request:

            result = self.client.receive_messages()

        self.assertEqual(result, messages)

        args, kwargs = mock_request.call_args

        self.assertEqual(args[0], "GET")
        self.assertEqual(
            args[1],
            "http://127.0.0.1:5000/api/messages/inbox"
        )
        self.assertEqual(
            kwargs["headers"]["Authorization"],
            "Bearer test-session-token"
        )

    def test_acknowledge_message(self):
        response = self.make_response(
            {"message": "Message acknowledged."}
        )

        with patch.object(
            self.client.session,
            "request",
            return_value=response
        ) as mock_request:

            result = self.client.acknowledge_message(5)

        self.assertEqual(result["message"], "Message acknowledged.")

        args, kwargs = mock_request.call_args

        self.assertEqual(args[0], "POST")
        self.assertEqual(
            args[1],
            "http://127.0.0.1:5000/api/messages/5/ack"
        )
        self.assertEqual(
            kwargs["headers"]["Authorization"],
            "Bearer test-session-token"
        )

    def test_acknowledge_message_rejects_invalid_ids(self):
        invalid_ids = [0, -1, "5", None, True, 1.5]

        for message_id in invalid_ids:
            with self.subTest(message_id=message_id):
                with self.assertRaises(APIError):
                    self.client.acknowledge_message(message_id)

    def test_message_methods_require_authentication(self):
        self.client.token = None

        with self.assertRaises(APIError):
            self.client.send_message({"ciphertext": "data"})

        with self.assertRaises(APIError):
            self.client.receive_messages()

        with self.assertRaises(APIError):
            self.client.acknowledge_message(1)

    def test_server_error_raises_api_error(self):
        response = self.make_response(
            {"error": "Message not found."},
            404
        )

        with patch.object(
            self.client.session,
            "request",
            return_value=response
        ):
            with self.assertRaises(APIError) as context:
                self.client.acknowledge_message(999)

        self.assertEqual(context.exception.status_code, 404)
        self.assertEqual(str(context.exception), "Message not found.")


if __name__ == "__main__":
    unittest.main()
