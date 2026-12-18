# System Design

**Project:** Secure Communication Suite: A Cryptography Application in Python  
**Course:** CSE461 Cryptography and Security, Fall 2026  
**Institution:** Ain Shams University, Faculty of Engineering, Computer and Systems Engineering Department  
**Version:** 1.1, 18 December 2026

## 1. Architecture

The suite has four layers. Each layer uses only the layers below it, so the cryptographic modules can be tested without the interfaces.

```mermaid
flowchart TB
    subgraph L1[Interfaces]
        GUI[Desktop application<br/>gui.py]
        CLIENT[Terminal client<br/>terminal_chat.py]
        RELAY[Relay server<br/>terminal_chat.py]
    end
    subgraph L2[Services]
        MSG[Message service<br/>message_service.py]
        TLS[Secure transport<br/>secure_transport.py]
    end
    subgraph L3[Security]
        AUTH[Authentication<br/>authentication.py]
        KM[Key manager<br/>key_manager.py]
    end
    subgraph L4[Cryptography]
        AES[AES-EAX<br/>aes_cipher.py]
        RSA[RSA-OAEP and RSA-PSS<br/>rsa_crypto.py]
        HASH[SHA-256<br/>hashing.py]
    end
    GUI --> MSG
    CLIENT --> MSG
    CLIENT --> TLS
    CLIENT --> RSA
    RELAY --> TLS
    RELAY --> RSA
    MSG --> AUTH
    MSG --> AES
    MSG --> RSA
    AUTH --> KM
    KM --> AES
```

*Figure 1. Layers and dependencies. The hashing module is a standalone tool. RSA signatures use the SHA-256 implementation in PyCryptodome.*

## 2. Components

| Component | Main functions | Purpose |
|---|---|---|
| `aes_cipher.py` | `generate_key`, `encrypt_message`, `decrypt_message`, `encrypt_file`, `decrypt_file` | Authenticated encryption of text and files |
| `rsa_crypto.py` | `generate_keys`, `wrap_key`, `unwrap_key`, `sign_message`, `verify_signature`, key export and import | Key delivery and digital signatures |
| `hashing.py` | `calculate_hash`, `verify_integrity` | SHA-256 hash, and comparison with a trusted hash |
| `key_manager.py` | `derive_key`, `save_key`, `load_key`, `generate_dh_keys`, `get_shared_key` | Password-derived keys, encrypted key files, Diffie-Hellman |
| `authentication.py` | `register`, `login` | Password accounts |
| `message_service.py` | `create_account`, `authenticate`, `create_envelope`, `decrypt_envelope`, mailbox functions | Combines the modules into a message workflow |
| `secure_transport.py` | `create_server_context`, `create_client_context` | TLS settings for the relay and its clients |
| `terminal_chat.py` | `SecureRelayServer`, `RelayHandler`, `TerminalClient` | Relay protocol and terminal client |
| `gui.py` | `AuthWindow`, `MailWindow` | Desktop application |

Encrypted key files, Diffie-Hellman, the hashing functions, and file encryption are available as library functions. They are tested, but the two interfaces do not call them.

## 3. Account and sign-in design

**Creating an account.** The suite hashes the password with a random 16-byte salt and stores the salt and hash in `users.json`. It then generates a 2048-bit RSA key pair, encrypts the private key with the password, and saves both keys.

**Signing in.** The suite hashes the entered password with the stored salt and compares the result in constant time. If it matches, the same password unlocks the private key, which then stays in memory for the session.

**Signing in to the relay.** The relay never receives the password. It sends a random 32-byte challenge, the client signs it with its private key, and the relay checks the signature with the public key it has on record.

## 4. Message design

### 4.1 Message flow

```mermaid
sequenceDiagram
    participant A as Alice
    participant R as Relay
    participant B as Bob
    A->>R: Open TLS connection and check certificate
    R-->>A: Random challenge
    A->>R: Signed challenge
    A->>R: Request Bob's public key
    R-->>A: Bob's public key
    Note over A: Encrypt text with a new AES key<br/>Wrap the AES key for Bob<br/>Sign the text
    A->>R: Envelope
    Note over R: Queue the envelope<br/>(cannot decrypt it)
    B->>R: Sign in and check inbox
    R-->>B: Envelope
    B->>R: Request Alice's public key
    R-->>B: Alice's public key
    Note over B: Unwrap the AES key<br/>Check the tag and decrypt<br/>Verify the signature
```

*Figure 2. Sending a message through the relay.*

The desktop application uses the same envelope, but reads public keys from the local disk and writes the envelope to the recipient's mailbox file.

### 4.2 Envelope format

The envelope is a JSON object. Binary values are encoded in base64.

| Field | Content |
|---|---|
| `id` | Random message identifier |
| `sender`, `recipient` | Usernames |
| `sent_at` | Time of sending, in UTC |
| `wrapped_key` | AES-256 key, encrypted with the recipient's RSA public key |
| `nonce`, `ciphertext`, `tag` | Output of AES-EAX |
| `signature` | RSA-PSS signature over the plaintext |

### 4.3 File formats

| File | Layout |
|---|---|
| Encrypted file | `AES-EAX-FILE-V1` (15 bytes), nonce (16), tag (16), ciphertext |
| Key file from `save_key` | Salt (16 bytes), nonce (16), tag (16), encrypted key |
| Private key | PKCS#8 PEM, protected by AES-256-CBC with a key from PBKDF2-HMAC-SHA512, 600,000 rounds |

## 5. Relay protocol

A client must complete `challenge` followed by `register` or `login` before using any other operation.

| Operation | Purpose |
|---|---|
| `challenge` | Get a random challenge, and learn whether the username is registered |
| `register` | Store a new public key, with a signed challenge as proof that the client holds the private key |
| `login` | Sign in to an existing identity with a signed challenge |
| `users` | List registered usernames |
| `key` | Get a user's public key |
| `send` | Queue an envelope; the sender name must match the signed-in user |
| `poll` | Collect queued envelopes and empty the queue |
| `quit` | End the session |

## 6. Design decisions

| Decision | Reason | Cost |
|---|---|---|
| AES in EAX mode | One operation gives both confidentiality and integrity | Slower than GCM, because each block is processed twice |
| A new AES key for every message | Limits the damage if one message key is exposed | One RSA operation per message |
| RSA for both key wrapping and signatures | One algorithm family to learn, test, and explain | Larger keys and slower key generation than elliptic curves |
| Password-derived key for the private key | The user has one secret to remember | A weak password weakens both login and key protection |
| End-to-end encryption inside TLS | The relay can route messages but not read them | Clients must obtain the correct public keys |

## 7. Trust boundaries and limitations

| Party | Can see | Trusted for |
|---|---|---|
| Network observer | Addresses, timing, and size of encrypted traffic | Nothing |
| Relay operator | Sender, recipient, time, and size of each message | Correct public keys and availability |
| Someone with a copy of the disk | Usernames, message metadata, and encrypted data | Nothing; the password protects the private key |

The design has the following known limitations:

1. **The signature covers only the message text.** The sender, recipient, time, and identifier are not signed. A dishonest relay could change the time, or deliver a message twice, and the signature would still verify. A recipient could also re-encrypt a signed message for a third person, as if the sender had written to that person. An honest relay blocks this last case, because the sender name must match the signed-in user.
2. **Login challenges and messages are signed in the same way.** A dishonest relay could send chosen text instead of a random challenge, and then present the client's reply as a signed message.
3. **The relay vouches for public keys.** A dishonest relay could hand out its own key instead of the recipient's. Users should compare key fingerprints through another channel.
4. **There is no forward secrecy.** If a user's RSA private key is stolen, earlier messages to that user can be decrypted.
5. **Queued messages are kept in memory.** They are lost if the relay stops, or if a client disconnects while collecting them.
6. **An invalid signature is reported, not blocked.** The message text is still displayed, next to a warning.

Limitations 1 and 2 can be fixed by signing a labelled structure that includes the message type, sender, recipient, time, identifier, and text.
