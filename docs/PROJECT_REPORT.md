# Secure Communication Suite: A Cryptography Application in Python

**Course:** CSE461 Cryptography and Security, Fall 2026  
**Institution:** Ain Shams University, Faculty of Engineering, Computer and Systems Engineering Department  
**Submitted to:** Prof. Ayman Bahaa Eldin and Dr. Islam Tharwat Abdel Halim  
**Team:** Mai Hamed [ID], Maryam Hamdy [ID], Kareem [surname] [ID], Rana Tarek [ID]  
**Date:** 18 December 2026

## Abstract

Two people who communicate over the internet need to know that nobody else can read their messages, that the messages were not changed, and that they came from the right person. This project builds a Python application that provides these properties by combining a block cipher (AES-EAX), a public key cryptosystem (RSA), a hash function (SHA-256), password authentication, and key management. Users work through a desktop application or through terminal clients connected by a TLS relay that cannot read their messages. All 52 automated tests pass, including a complete message exchange between two clients over TLS. Further checks of the design showed that message signatures should also cover the sender, recipient, and time. The report explains this limitation and how to correct it.

## 1. Introduction

### 1.1 Problem statement

Cryptographic algorithms are widely available in libraries, but an algorithm alone does not make an application secure. Encryption without authentication allows undetected changes. Public keys from an unknown source allow impersonation. Keys stored in plain files defeat the encryption they support. The problem addressed here is how to combine standard algorithms into one application so that messages stay protected while they are sent and while they are stored.

### 1.2 Objectives

| No. | Objective | Measured by |
|---|---|---|
| O1 | Encrypt messages and files so that wrong keys and modified data are always rejected | AES tests with wrong keys and modified data |
| O2 | Deliver message keys to the intended recipient only, and identify the author of a message | RSA and message service tests |
| O3 | Store passwords and private keys so that the stored files do not reveal them | Authentication and key manager tests, and file inspection |
| O4 | Exchange messages through a network service that cannot read them | Relay test over TLS |
| O5 | Identify what the finished design does not protect | Misuse checks |

### 1.3 Structure of this report

Section 2 reviews related work and explains the choice of algorithms. Section 3 describes the method. Sections 4 to 7 cover the four project phases and answer the questions set for each. Section 8 analyses the results, and section 9 concludes. The Phase 1 documents and the full test report are separate documents: the [Project Plan](PROJECT_PLAN.md), the [Software Requirements Specification](SRS.md), the [System Design](SYSTEM_DESIGN.md), and the [Test Report](TESTING.md).

## 2. Literature survey

### 2.1 Symmetric encryption

AES is the current standard block cipher [1]. DES, the other option in the project specification, has a 56-bit key, which is short enough to be found by exhaustive search. AES was therefore the only reasonable choice.

A block cipher also needs a mode of operation. Older modes such as CBC hide the content but do not detect changes, so a separate integrity check must be added correctly. Authenticated modes do both jobs at once. The two main candidates were EAX [2] and GCM [3]. GCM is faster and is standardised by NIST, but it normally uses a 96-bit nonce, and repeating a nonce under the same key can expose its authentication key. EAX is slower because it processes the data twice, but it accepts nonces of any length and has a security proof based only on the strength of the block cipher. For short messages the speed difference is not noticeable. EAX was chosen, and it is also the mode used in the course's skeleton code.

### 2.2 Public key cryptography

Public key cryptography solves the problem of agreeing on a key without meeting first. Diffie and Hellman introduced key agreement [4], and Rivest, Shamir, and Adleman introduced a system for both encryption and signatures [5].

RSA is only secure with suitable padding. Bleichenbacher showed that the older PKCS #1 v1.5 encryption padding can be attacked when a server reveals whether the padding is valid [6]. OAEP was designed to resist attacks with chosen ciphertexts [7], and PSS gives signatures a strong security proof [8]. The current RSA standard, RFC 8017, requires support for both in new applications [9]. This project uses OAEP and PSS only.

Elliptic curve cryptography gives the same strength with much smaller keys. RSA was chosen because one algorithm family covers both key wrapping and signatures, and because it follows the course material closely. The cost is larger messages and slower key generation. RSA-2048 is usually rated at about 112 bits of security [10], so it, and not AES-256, sets the overall strength of the suite.

### 2.3 Hashing and password storage

MD5 is no longer suitable for integrity, because Wang and Yu showed how to produce two inputs with the same hash [11]. SHA-256 [12] has no known practical collision attack and was chosen instead.

A fast hash is a poor way to store passwords, because an attacker with a stolen file can test guesses quickly. PBKDF2 slows down each guess by repeating the hash many times [13]. OWASP recommends 600,000 rounds with HMAC-SHA256 [14], which is the value used here. Argon2id [15] is a stronger option, because it also uses a large amount of memory and so resists attacks with graphics cards. PBKDF2 was kept because PyCryptodome supports it directly.

### 2.4 Secure messaging

TLS protects a connection between a client and a server [16]. It does not protect a message from the server itself. End-to-end systems therefore encrypt the content before it reaches the server. OpenPGP does this with a hybrid design: the message is encrypted with a symmetric key, and that key is encrypted for the recipient [17]. This project follows the same pattern. Signal goes further and changes its keys continuously, so that a stolen key does not expose earlier messages [18]. This property, forward secrecy, is missing from designs that rely on one long-term RSA key, including this one.

Combining encryption and signatures also needs care. Davis showed that if a signature does not name the recipient, the recipient can re-encrypt the signed text for someone else, who will believe that it was meant for them [19]. Section 8.2 tests this project against that attack.

### 2.5 Summary of choices

| Need | Options considered | Choice | Main reason |
|---|---|---|---|
| Symmetric encryption | DES, AES | AES, 256-bit keys | DES keys are too short |
| Mode of operation | CBC, GCM, EAX | EAX | Built-in integrity, flexible nonce |
| Asymmetric encryption | RSA, ECC | RSA-2048 with OAEP | One family for encryption and signatures |
| Signatures | PKCS #1 v1.5, PSS | RSA-PSS | Stronger security proof |
| Hashing | MD5, SHA-256 | SHA-256 | MD5 collisions are practical |
| Password storage | Plain hash, PBKDF2, Argon2id | PBKDF2, 600,000 rounds | Meets OWASP advice, available in the library |
| Network protection | Custom protocol, TLS | TLS 1.2 or later | Reviewed standard with certificate checks |

## 3. Methodology

The work followed the four phases in the project specification. Four rules guided the design and development:

1. **Use reviewed implementations.** The algorithms come from PyCryptodome and the Python standard library. The project's own code combines them.
2. **Separate the modules.** Each algorithm has its own module with a small interface, so that members could work in parallel on Git branches.
3. **Test failure as well as success.** For each protection, tests check that a wrong key, a wrong password, or modified data is rejected.
4. **Question the finished design.** After integration, misuse checks looked for attacks that use the functions correctly but in an unexpected way.

Evidence was collected in four ways: automated tests, a walkthrough of the desktop application, misuse checks, and timing measurements. The test environment and procedures are described in the [Test Report](TESTING.md).

## 4. Phase 1: Design and planning

**Deliverables:** [Project Plan](PROJECT_PLAN.md), [Software Requirements Specification](SRS.md), and [System Design](SYSTEM_DESIGN.md).

### 4.1 What are the key components of the Secure Communication Suite?

The suite has the six modules required by the specification, and two interfaces that make them usable:

1. Block cipher module (AES)
2. Public key cryptosystem module (RSA)
3. Hashing module (SHA-256)
4. Key management module
5. Authentication module
6. Internet services security module (message service, TLS transport, and relay)
7. Interfaces: a desktop application and a terminal client

### 4.2 What cryptographic techniques will be used in the project?

| Technique | Used for |
|---|---|
| AES-256 in EAX mode | Encrypting messages, files, and stored keys |
| RSA-2048 with OAEP | Wrapping the AES key of each message for the recipient |
| RSA-2048 with PSS | Signing messages, and signing in to the relay |
| SHA-256 | Integrity checks, and as a building block of the other techniques |
| PBKDF2, 600,000 rounds | Password hashing, and turning passwords into keys |
| Diffie-Hellman, 2048-bit group from RFC 3526 [20] | Agreeing on a shared AES key |
| TLS 1.2 or later | Protecting the connection between client and relay |

### 4.3 What are the main functions of each module in the suite?

| Module | Main functions |
|---|---|
| Block cipher | Generate keys; encrypt and decrypt text and files; detect modified data |
| Public key cryptosystem | Generate, export, and import key pairs; wrap and unwrap AES keys; sign and verify messages |
| Hashing | Calculate a SHA-256 hash; compare data with a trusted hash |
| Key management | Derive keys from passwords; save and load encrypted key files; perform Diffie-Hellman |
| Authentication | Register users; check passwords at login |
| Internet services security | Build and open encrypted envelopes; set up TLS; authenticate clients; route messages |

## 5. Phase 2: Development of cryptographic modules

**Deliverables:** `src/crypto/aes_cipher.py`, `src/crypto/rsa_crypto.py`, and `src/crypto/hashing.py`, with 31 tests.

### 5.1 How does the block cipher module work?

The module uses AES in EAX mode. To encrypt, it takes a key and a plaintext, creates a fresh random 16-byte nonce, and returns three values: the nonce, the ciphertext, and a 16-byte authentication tag. All three are needed for decryption.

To decrypt, the module recalculates the tag from the key, nonce, and ciphertext. If the key is wrong, or if any byte has changed, the tags do not match. The module then raises an error and returns no plaintext.

```python
key = generate_key(32)                      # 256-bit key
encrypted = encrypt_message("Hello", key)   # nonce, ciphertext, tag
plaintext = decrypt_message(encrypted, key) # b"Hello", or ValueError
```

Files are handled in the same way. The nonce and tag are stored at the start of the encrypted file, and the decrypted file is written only after the tag has been verified.

### 5.2 What is the role of the public key cryptosystem module?

The module has two roles:

- **Delivering keys.** AES needs the same key on both sides. The sender creates a new AES key for each message and encrypts it with the recipient's public key. Only the recipient's private key can recover it. RSA encrypts just this short key, because it is slow and cannot encrypt long data directly.
- **Proving authorship.** The sender signs the message with their private key. Anyone with the sender's public key can check the signature, but only the sender can create it. Signatures are also used to sign in to the relay.

### 5.3 How does the hashing module ensure data integrity?

SHA-256 turns data of any length into a fixed 256-bit value. Even a small change in the data gives a completely different value, and it is not practical to find other data with the same value. The module calculates the hash of the received data and compares it with the original hash. If they differ, the data has changed.

This works only if the original hash comes from a trusted source. An attacker who can change both the data and the hash would not be detected. For this reason, messages in the suite are not protected by a plain hash. They are protected by the AES-EAX tag, which needs the secret key, and by the RSA-PSS signature, which signs the SHA-256 hash of the message with the sender's private key.

## 6. Phase 3: Development of key management and authentication modules

**Deliverables:** `src/security/key_manager.py` and `src/security/authentication.py`, with 16 tests.

### 6.1 How does the key management module secure key distribution and storage?

**Storage.** Keys are never written to disk in readable form. The `save_key` function turns the user's password into a 256-bit key with PBKDF2 and a random salt, and then encrypts the stored key with AES-EAX. A wrong password or a modified file causes an error. The RSA private key of each account is protected in a similar way, as an encrypted PEM file that also uses PBKDF2 with 600,000 rounds.

**Distribution.** The suite offers two methods:

| Method | How it works | Where it is used |
|---|---|---|
| RSA key wrapping | The sender encrypts a new AES key with the recipient's public key | Every message in both interfaces |
| Diffie-Hellman | Each side sends a public value, and both calculate the same AES key | Available as a library function; tested, but not used by the interfaces |

Diffie-Hellman does not prove who is on the other side. Without authentication, an attacker in the middle could agree on a separate key with each person. This is one reason why the message workflow uses RSA keys linked to usernames.

### 6.2 What authentication mechanisms are implemented in the authentication module?

The authentication module implements **password-based authentication** through `register` and `login`. Passwords are stored only as a PBKDF2-HMAC-SHA256 hash with a random 16-byte salt for each user.

Two further mechanisms are added where the suite uses the network:

- **Challenge and response.** A client proves its identity to the relay by signing a random challenge.
- **Server certificate.** The client checks the relay's TLS certificate before it sends anything.

### 6.3 How does the authentication module verify user identities?

1. The user enters a username and password.
2. The module finds the user's record and reads the salt.
3. It hashes the entered password with that salt and 600,000 rounds.
4. It compares the result with the stored hash, using a comparison that takes the same time wherever the values differ.
5. If the values match, the same password is used to unlock the user's private RSA key.

The salt ensures that two users with the same password have different hashes, so an attacker cannot use a table of precomputed hashes. The message shown for a failed login does not reveal whether the username or the password was wrong.

When the user connects to the relay, the password stays on the user's computer. The relay sends 32 random bytes, the client signs them, and the relay verifies the signature with the stored public key. A new challenge is used for each login, so a recorded response cannot be used again.

## 7. Phase 4: Integration and testing

**Deliverables:** the integrated suite, 52 test cases, and the [Test Report](TESTING.md).

### 7.1 How are the different modules integrated into the Secure Communication Suite?

The message service, `message_service.py`, connects the modules. Both interfaces call it, so both use the same protection. The layers are shown in Figure 1 of the [System Design](SYSTEM_DESIGN.md).

| Step | Action | Module |
|---|---|---|
| 1 | Check the password and unlock the private key | Authentication, key management, RSA |
| 2 | Create a new AES key and encrypt the message | AES |
| 3 | Wrap the AES key with the recipient's public key | RSA-OAEP |
| 4 | Sign the message with the sender's private key | RSA-PSS with SHA-256 |
| 5 | Deliver the envelope through a local mailbox or the relay | Message service, TLS |
| 6 | Unwrap the key, check the tag, and decrypt | RSA-OAEP, AES |
| 7 | Verify the sender's signature and show the result | RSA-PSS with SHA-256 |

![Sign-up window of the desktop application](images/gui_signup.png)

*Sign-up window of the desktop application.*

![Inbox of the desktop application with a verified message](images/gui_inbox.png)

*Inbox of the desktop application, showing a message with a verified signature.*

### 7.2 What types of tests were conducted on the suite?

| Type | Purpose | Amount |
|---|---|---|
| Unit tests | Check each module separately | 47 tests |
| Message service, transport settings, and relay tests | Check that the modules work together | 5 tests |
| Desktop walkthrough | Check sign-up, sign-in, sending, and reading | 6 steps |
| Misuse checks | Look for weaknesses in the design | 3 checks |
| Timing measurements | Compare the cost of the operations | 5 operations |

Many of the unit tests are negative tests, which check that the suite refuses wrong keys, wrong passwords, invalid input, and modified data.

### 7.3 How does the suite secure internet services?

The relay is an example of an internet service: it accepts connections, identifies clients, and passes messages between them. The suite protects it in three layers.

| Layer | Protection | Threat addressed |
|---|---|---|
| Connection | TLS 1.2 or later, with a check of the server's certificate and name | Eavesdropping, modification in transit, and false servers |
| Access | Signed challenge, and a check that the sender name matches the signed-in user | Use of another person's account |
| Message | AES-EAX encryption, RSA-wrapped key, and signature | A relay operator who reads or changes messages |

The layers support each other. TLS hides information such as usernames from the network, which the message layer does not. The message layer hides the content from the relay, which TLS does not. Stored data is also protected, because mailboxes contain only encrypted envelopes and private keys are encrypted with the user's password.

## 8. Analysis of results

### 8.1 Achievement of the objectives

| Objective | Result | Evidence |
|---|---|---|
| O1. Encryption that rejects errors | Achieved | 24 AES tests pass, including wrong keys and modified text and files |
| O2. Key delivery and authorship | Achieved, with a limitation | 4 RSA and 3 message service tests pass; the signature does not cover the recipient (section 8.2) |
| O3. Protected storage | Achieved | 16 tests pass; inspection confirmed an encrypted private key file and an encrypted mailbox |
| O4. A service that cannot read messages | Achieved on one computer | The two-client TLS test passes; separate computers were not tested |
| O5. Identified limits | Achieved | Three signature weaknesses confirmed |

### 8.2 Security analysis

The automated tests show that changes to the encrypted content are detected. The misuse checks asked a different question: what can be changed *without* detection? The signature covers only the message text, and this has three effects:

1. The time and identifier of an envelope can be changed, and the signature still verifies.
2. A recipient can encrypt a received message for a third person, who then sees it as a verified message from the original sender. This is the attack described by Davis [19].
3. Login challenges and messages are signed in the same way. A dishonest relay could therefore ask a client to "sign in" with chosen text, and use the answer as a signed message.

An outside attacker cannot use these weaknesses through an honest relay. TLS prevents changes on the network, and the relay rejects a false sender name. They matter if the relay is dishonest, or if someone can write to the local mailbox files. All three have the same solution: sign a labelled structure that contains the message type, sender, recipient, time, identifier, and text.

This result shows that correct algorithms are not enough. Every cryptographic function in the suite behaved as designed, and the weaknesses came from the choice of *what* to sign.

### 8.3 Performance analysis

| Operation | Mean time |
|---|---|
| Password hashing | 32.7 ms |
| RSA-2048 key generation | 126.7 ms |
| Creating an envelope | 1.05 ms |
| Opening an envelope | 1.02 ms |
| AES-EAX encryption of 10 MiB | 12.4 ms |

- **Password hashing is slow on purpose.** A user does not notice 33 ms, but an attacker must pay this cost for every guess.
- **The hybrid design is justified.** AES encrypted 10 MiB in about 12 ms. RSA is used only for short values, which keeps the cost of a message close to 1 ms.
- **Short messages carry a fixed overhead.** A 14-character message becomes a 939-byte envelope, mainly because of the 256-byte wrapped key and the 256-byte signature. Elliptic curves would reduce this.

### 8.4 Limitations

- The relay is trusted to provide correct public keys, and the first person to register a username owns it.
- There is no forward secrecy. A stolen private key exposes earlier messages to that user.
- Queued messages are kept in memory and are lost if the relay stops.
- The relay was tested on one computer with a self-signed certificate.
- The desktop application works only between accounts on the same computer.

## 9. Conclusions and future work

The project delivers all six modules in the specification and combines them into a working application. Messages are encrypted with a new AES key, the key is delivered with RSA, the author is identified by a signature, and the relay passes on messages that it cannot read. All 52 automated tests pass.

Three conclusions follow from the work:

1. Hybrid encryption gives the convenience of public keys at a cost close to that of symmetric encryption.
2. Transport security and end-to-end encryption solve different problems, and a messaging service needs both.
3. The security of an application depends on how its algorithms are combined. Tests of each module did not reveal the signature weaknesses, but a review of the whole design did.

Future work, in order of importance:

1. Sign the sender, recipient, time, identifier, and message type together with the text.
2. Let users compare key fingerprints, so that they do not depend on the relay for correct keys.
3. Add forward secrecy with authenticated Diffie-Hellman, building on the existing key agreement functions.
4. Store queued messages on disk, and delete them only after the client confirms delivery.
5. Connect the desktop application to the relay, and test it between separate computers.

## References

1. NIST, *Advanced Encryption Standard (AES)*, FIPS 197, 2001 (updated 2023).
2. M. Bellare, P. Rogaway, and D. Wagner, "The EAX Mode of Operation," *Fast Software Encryption (FSE 2004)*, LNCS 3017, 2004.
3. M. Dworkin, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, NIST SP 800-38D, 2007.
4. W. Diffie and M. Hellman, "New Directions in Cryptography," *IEEE Transactions on Information Theory*, vol. 22, no. 6, 1976.
5. R. Rivest, A. Shamir, and L. Adleman, "A Method for Obtaining Digital Signatures and Public-Key Cryptosystems," *Communications of the ACM*, vol. 21, no. 2, 1978.
6. D. Bleichenbacher, "Chosen Ciphertext Attacks Against Protocols Based on the RSA Encryption Standard PKCS #1," *CRYPTO '98*, LNCS 1462, 1998.
7. M. Bellare and P. Rogaway, "Optimal Asymmetric Encryption," *EUROCRYPT '94*, LNCS 950, 1995.
8. M. Bellare and P. Rogaway, "The Exact Security of Digital Signatures: How to Sign with RSA and Rabin," *EUROCRYPT '96*, LNCS 1070, 1996.
9. K. Moriarty et al., *PKCS #1: RSA Cryptography Specifications Version 2.2*, RFC 8017, 2016.
10. E. Barker, *Recommendation for Key Management: Part 1 – General*, NIST SP 800-57 Part 1 Rev. 5, 2020.
11. X. Wang and H. Yu, "How to Break MD5 and Other Hash Functions," *EUROCRYPT 2005*, LNCS 3494, 2005.
12. NIST, *Secure Hash Standard (SHS)*, FIPS 180-4, 2015.
13. K. Moriarty, B. Kaliski, and A. Rusch, *PKCS #5: Password-Based Cryptography Specification Version 2.1*, RFC 8018, 2017.
14. OWASP, *Password Storage Cheat Sheet*, OWASP Cheat Sheet Series.
15. A. Biryukov et al., *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*, RFC 9106, 2021.
16. E. Rescorla, *The Transport Layer Security (TLS) Protocol Version 1.3*, RFC 8446, 2018.
17. P. Wouters et al., *OpenPGP*, RFC 9580, 2024.
18. T. Perrin and M. Marlinspike, *The Double Ratchet Algorithm*, Signal, 2016.
19. D. Davis, "Defective Sign & Encrypt in S/MIME, PKCS#7, MOSS, PEM, PGP, and XML," *USENIX Annual Technical Conference*, 2001.
20. T. Kivinen and M. Kojo, *More Modular Exponential (MODP) Diffie-Hellman Groups for Internet Key Exchange*, RFC 3526, 2003.
