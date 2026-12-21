# Test Report

**Project:** Secure Communication Suite: A Cryptography Application in Python  
**Course:** CSE461 Cryptography and Security, Fall 2026  
**Institution:** Ain Shams University, Faculty of Engineering, Computer and Systems Engineering Department  
**Version:** 1.1, 18 December 2026

## 1. Summary

All 52 automated tests passed on 18 December 2026. A walkthrough of the desktop application also succeeded. Separate misuse checks confirmed three weaknesses in what the message signature covers. They are described in section 5.

## 2. How to run the tests

From the project root, with the dependencies installed:

```bash
python3 -m unittest discover -s tests -v
```

The relay test creates a temporary certificate with the `openssl` command and opens a port on `127.0.0.1`. If `openssl` is not installed, that test is skipped.

**Test environment:** Python 3.13.0, PyCryptodome 4.8.0, OpenSSL 4.0.3, macOS on an Apple M3.

## 3. Automated tests

| Test file | Tests | What is checked | Result |
|---|---|---|---|
| `test_aes.py` | 24 | Text and file encryption, empty and Unicode input, key sizes, unique nonces, wrong keys, invalid input, modified data | Pass |
| `test_rsa.py` | 4 | Key export and import, key wrapping, valid signature, signature on a modified message | Pass |
| `test_hashing.py` | 3 | Agreement with Python's `hashlib`, unchanged message, modified message | Pass |
| `test_key_manager.py` | 9 | Key derivation, encrypted key files, wrong password, modified key file, Diffie-Hellman agreement | Pass |
| `test_authentication.py` | 7 | Registration, login, wrong password, unknown user, duplicate user, salted hashes, Unicode password | Pass |
| `test_message_service.py` | 3 | Full encrypt and decrypt cycle, modified signature, modified ciphertext | Pass |
| `test_secure_transport.py` | 1 | Client requires a valid certificate and TLS 1.2 or later | Pass |
| `test_terminal_relay.py` | 1 | Two clients register, one signs in again, and a message is sent, decrypted, and verified over TLS | Pass |
| **Total** | **52** | | **All pass** |

```text
Ran 52 tests in 3.044s

OK
```

### 3.1 Selected test cases

| Case | Input | Expected result | Result |
|---|---|---|---|
| Wrong AES key | Ciphertext and a different key | `ValueError`, no plaintext returned | Pass |
| Modified encrypted file | One encrypted file with a changed byte | `ValueError` | Pass |
| Modified key file | Last byte of the key file changed | `ValueError` | Pass |
| Same password, two users | `alice` and `bob` with the same password | Two different stored hashes | Pass |
| Modified ciphertext in an envelope | First ciphertext byte changed | Message rejected | Pass |
| Modified signature in an envelope | Last signature byte changed | Message marked as not verified | Pass |
| Relay delivery | Message from Alice to Bob | Bob reads the original text, and the signature is verified | Pass |

## 4. Desktop application walkthrough

The desktop application has no automated tests. It was checked by running its windows in a separate folder with two new accounts.

| Step | Expected result | Result |
|---|---|---|
| Create accounts for Alice and Bob | Both accounts open a mailbox | Pass |
| Alice sends a message to Bob | The message appears in Alice's Sent folder | Pass |
| Bob signs in with a wrong password | "Username or password is incorrect." | Pass |
| Bob signs in and opens the message | Original text is shown, with "Signature verified" | Pass |
| Search Bob's mailbox file for the message text | Text is not found | Pass |
| Inspect Alice's private key file | Encrypted with AES-256-CBC and PBKDF2, 600,000 rounds | Pass |

## 5. Misuse checks

These checks ask what the signature does *not* protect. Each one confirmed a weakness that is listed as a limitation in section 7 of the [System Design](SYSTEM_DESIGN.md).

| Check | Method | Observation |
|---|---|---|
| Changed metadata | Change `sent_at` and `id` in a valid envelope, then open it | Signature still verifies |
| Forwarding | Bob decrypts Alice's message, then encrypts the same text and signature for Carol | Carol sees the message as verified and sent by Alice |
| Reused login proof | Sign chosen text as if it were a relay challenge, then place that signature in an envelope | Signature verifies as a message from Alice |

The checks were run directly on the message service. Through an honest relay, the forwarding case is blocked, because the relay rejects an envelope whose sender is not the signed-in user.

## 6. Performance

Each value is the mean of repeated runs on the test computer. The values show relative cost and are not a formal benchmark.

| Operation | Runs | Mean time |
|---|---|---|
| Password hashing (PBKDF2, 600,000 rounds) | 10 | 32.7 ms |
| RSA-2048 key pair generation | 10 | 126.7 ms |
| Create an envelope (100-character message) | 50 | 1.05 ms |
| Open an envelope (14-character message) | 50 | 1.02 ms |
| AES-EAX encryption of 10 MiB | 5 | 12.4 ms |

An envelope for a 14-character message is 939 bytes long. Most of this is the wrapped key and the signature, which have a fixed size.

## 7. What was not tested

- Connections between separate computers, or with a certificate from a public authority. All relay tests used `127.0.0.1` and a self-signed certificate.
- Rejection of an untrusted certificate in a live connection. Only the client settings are checked.
- Commands typed in the terminal client. The test calls the client class directly.
- Many clients at once, denial of service, and long-running operation.
- Windows and Linux.
