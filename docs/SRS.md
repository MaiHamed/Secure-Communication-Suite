# Software Requirements Specification

**Project:** Secure Communication Suite: A Cryptography Application in Python  
**Course:** CSE461 Cryptography and Security, Fall 2026  
**Institution:** Ain Shams University, Faculty of Engineering, Computer and Systems Engineering Department  
**Version:** 1.1, 18 December 2026

## 1. Introduction

### 1.1 Purpose

This document states what the Secure Communication Suite must do, the qualities it must have, and how each requirement is checked. It is written for the project team and the course examiners.

### 1.2 Product overview

The suite is a Python application that lets users create accounts, encrypt and sign messages, and exchange them. It has two interfaces:

- a **desktop application**, which delivers messages between accounts on the same computer;
- a **terminal client and relay**, which deliver messages between clients over a TLS connection.

Both use the same cryptographic modules and the same message format.

### 1.3 Definitions

| Term | Meaning |
|---|---|
| Envelope | One encrypted message: the ciphertext, the wrapped AES key, the signature, and routing information |
| Key wrapping | Encrypting an AES key with the recipient's RSA public key |
| Authentication tag | A value produced by AES-EAX that reveals any change to the ciphertext |
| Identity | A user's RSA key pair |
| Relay | The server that stores public keys and forwards envelopes between clients |

### 1.4 User stories

The user stories come from the course project specification.

| ID | As a user, I want to… |
|---|---|
| US-1 | encrypt my messages using a block cipher, so that they can be securely transmitted |
| US-2 | use a public key cryptosystem to share keys securely with my communication partner |
| US-3 | verify the integrity of my received messages using hashing functions |
| US-4 | manage my cryptographic keys securely |
| US-5 | authenticate myself to the system, to ensure secure access |
| US-6 | secure my internet services using the provided cryptographic modules |

## 2. Operating environment

- Python 3 with PyCryptodome 3.19 or later. The desktop application also needs PySide6.
- TLS and networking use the Python standard library.
- OpenSSL is needed to create a certificate for the relay.
- Clients need network access to the relay and a copy of its certificate, or of the certificate authority that issued it.

## 3. Functional requirements

| ID | The system shall… | Story |
|---|---|---|
| FR-01 | generate random AES keys of 128, 192, or 256 bits | US-1 |
| FR-02 | encrypt and decrypt text and files with AES, and reject a wrong key or modified data | US-1 |
| FR-03 | generate RSA key pairs of at least 2048 bits, and export and import them | US-2 |
| FR-04 | wrap an AES key for a recipient, and unwrap it with the recipient's private key | US-2 |
| FR-05 | sign a message with the sender's private key, and verify it with the sender's public key | US-3 |
| FR-06 | calculate a SHA-256 hash and compare it with a trusted value | US-3 |
| FR-07 | store a symmetric key in a file encrypted with a password | US-4 |
| FR-08 | store each user's private key encrypted with that user's password | US-4 |
| FR-09 | let two parties agree on a shared AES key with Diffie-Hellman | US-4 |
| FR-10 | register users and check passwords without storing the passwords | US-5 |
| FR-11 | authenticate a client to the relay without sending the password | US-5 |
| FR-12 | protect all traffic between client and relay with TLS, and verify the relay's certificate | US-6 |
| FR-13 | deliver envelopes to the right recipient without the relay being able to read them | US-6 |
| FR-14 | provide a desktop interface for sign-up, sign-in, sending, and reading messages | US-1, US-5 |
| FR-15 | provide a terminal interface for the relay and its clients | US-6 |

## 4. Non-functional requirements

| ID | Quality | Requirement |
|---|---|---|
| NFR-01 | Confidentiality | Message text and passwords shall never be sent to the relay in readable form |
| NFR-02 | Integrity | Modified ciphertext shall be rejected, and an invalid signature shall be reported to the user |
| NFR-03 | Password storage | Passwords shall be hashed with a random salt and at least 600,000 rounds of PBKDF2-HMAC-SHA256 |
| NFR-04 | Transport security | Connections older than TLS 1.2 shall be refused |
| NFR-05 | Usability | Failures shall produce a readable error message |
| NFR-06 | Portability | The code shall depend only on Python and the packages in `requirements.txt` |
| NFR-07 | Testability | All automated tests shall run with a single command |

## 5. External interfaces

### 5.1 User interfaces

- **Desktop:** `python3 main.py` opens the sign-in window, followed by the mailbox window.
- **Relay:** `python3 main.py server --cert FILE --key FILE [--host HOST] [--port PORT]`
- **Terminal client:** `python3 main.py client --ca FILE [--host HOST] [--port PORT]`, with the commands `/users`, `/inbox`, `/send USER message`, and `/quit`.

### 5.2 Network interface

Clients and relay exchange one JSON object per line over a TLS connection. The default address is `127.0.0.1`, port 8765. The operations are described in section 5 of the [System Design](SYSTEM_DESIGN.md).

### 5.3 Stored data

| File | Content |
|---|---|
| `users.json` | Salt and password hash for each user |
| `app_data/identities/` | Public keys, and password-encrypted private keys |
| `app_data/mailboxes/` | Encrypted envelopes used by the desktop application |
| `app_data/relay_identities.json` | Public keys registered with the relay |

## 6. Constraints and assumptions

- Usernames are 3 to 32 characters long and use letters, digits, dots, dashes, and underscores. Passwords have at least 8 characters.
- The relay is trusted to hand out the correct public keys and to stay available. It is not trusted with message content.
- The first client to register a username on the relay owns it. The relay does not check who that person is.
- The suite is a course demonstration. It has not had an independent security review.

## 7. Traceability

"Automated" means that the requirement is covered by the test suite. "Walkthrough" means that it was checked by the GUI walkthrough in the [Test Report](TESTING.md).

| Requirement | Implemented in | Evidence |
|---|---|---|
| FR-01, FR-02 | `src/crypto/aes_cipher.py` | Automated: `test_aes.py` |
| FR-03, FR-04, FR-05 | `src/crypto/rsa_crypto.py` | Automated: `test_rsa.py`, `test_message_service.py` |
| FR-06 | `src/crypto/hashing.py` | Automated: `test_hashing.py` |
| FR-07, FR-09 | `src/security/key_manager.py` | Automated: `test_key_manager.py` |
| FR-08 | `src/services/message_service.py` | Walkthrough |
| FR-10 | `src/security/authentication.py` | Automated: `test_authentication.py` |
| FR-11, FR-13 | `src/interface/terminal_chat.py` | Automated: `test_terminal_relay.py` |
| FR-12 | `src/services/secure_transport.py` | Automated: `test_secure_transport.py`, `test_terminal_relay.py` |
| FR-14 | `src/interface/gui.py` | Walkthrough |
| FR-15 | `src/interface/terminal_chat.py` | Client and relay classes automated; typed commands not tested automatically |
