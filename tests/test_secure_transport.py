
import unittest

from src.services.secure_transport import create_app


class TestSecureTransport(unittest.TestCase):

    def setUp(self):
        self.app = create_app({
            "TESTING": True
        })

        self.client = self.app.test_client()

    def test_health_endpoint(self):

        response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)

        self.assertEqual(
            response.get_json(),
            {
                "status": "ok",
                "service": "secure-communication-suite"
            }
        )
import ssl
import unittest

from src.services.secure_transport import create_client_context


class TestSecureTransport(unittest.TestCase):
    def test_client_requires_certificate_verification_and_tls_12_or_newer(self):
        context = create_client_context(None)

        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)


if __name__ == "__main__":
    unittest.main()
