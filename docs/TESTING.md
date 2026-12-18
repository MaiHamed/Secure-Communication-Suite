# Test Plan and Results

## How to run

From the project root, with the dependencies installed:

```bash
python3 -m unittest discover -s tests -v
```

The TLS relay integration test creates a temporary certificate with the OpenSSL command-line tool and binds a temporary localhost port. On a restricted environment, run the command somewhere that permits localhost sockets.

## Coverage

- AES text and file encryption, decryption, invalid keys, and tamper detection.
- RSA public/private key import and export, AES-key wrapping, and signature verification.
- SHA-256 output and integrity checks.
- Password authentication, PBKDF2 key derivation, encrypted key storage, and Diffie-Hellman shared keys.
- End-to-end message decryption, signature verification, and rejection of modified ciphertext or signatures.
- TLS client certificate verification and a two-client relay flow covering TLS connection, first-time identity registration, signed-challenge login on reconnect, message send, decryption, and signature verification.

## Results

Run on 2026-12-18 with Python 3.13:

```text
Ran 52 tests
OK
```

The TLS integration test passed using a temporary self-signed certificate trusted by both clients. The test uses localhost; it does not validate deployment on a public network or with a public certificate authority.

## Known limits

- Relay queues are held in memory and are lost when the server stops.
- The relay accepts first-time public-key registration. A real deployment needs an out-of-band way to verify new users and prevent someone from claiming another person's username first.
- Clients trust the relay's TLS-protected public-key directory. A deployment should protect the relay and consider out-of-band key fingerprints or certificates so users can detect a compromised or replaced identity key.
- These tests do not cover load, denial-of-service resistance, certificate renewal, or multi-host firewall and DNS configuration.
