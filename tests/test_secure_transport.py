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
