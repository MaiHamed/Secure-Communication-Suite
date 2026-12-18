# Secure Communication Suite
 
A Python cryptography application developed for **CSE461 – Cryptography and Security** at Ain Shams University (Fall 2026).
 
## Project Overview
 
The Secure Communication Suite shows how secure communication systems protect data and verify users. It combines symmetric encryption, public-key cryptography, hashing, key management and authentication in one application.
 
## Features
 
- **AES Encryption:** Symmetric encryption using AES in EAX mode (128, 192 or 256-bit keys, 256-bit by default). It provides confidentiality and message authentication, and supports both text messages and files.
- **RSA Cryptography:** Public-key encryption and decryption, used to share keys securely.
- **SHA-256 Hashing:** Cryptographic hashing for data integrity checks.
- **Key Management:** Secure key generation, storage and distribution.
- **Authentication:** Password-based user authentication.
- **Secure Communication:** Integration of all modules into one application.
 
*Note: Individual modules are developed by different team members and then integrated.*
 
## Technologies Used
 
- Python 3
- PyCryptodome
- Git and GitHub
- Python `unittest`
 
## Project Structure
 
```text
Secure-Communication-Suite/
├── src/
│   ├── crypto/
│   │   ├── aes_cipher.py
│   │   ├── rsa_crypto.py
│   │   └── hashing.py
│   ├── security/
│   │   ├── key_manager.py
│   │   └── authentication.py
│   ├── services/
│   │   ├── message_service.py
│   │   └── secure_transport.py
│   └── interface/
│       └── cli.py
├── tests/
│   ├── test_aes.py
│   ├── test_key_manager.py
│   └── test_authentication.py
├── docs/
│   └── CSE461 Project Specification.pdf
├── main.py
├── requirements.txt
├── README.md
└── .gitignore
```
 
Each package folder under `src/` needs an `__init__.py` file.
 
## Installation
 
```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd Secure-Communication-Suite
python3 -m venv venv
```
 
Activate the virtual environment:
 
- **macOS / Linux:** `source venv/bin/activate`
- **Windows:** `venv\Scripts\activate`
 
Then install the dependencies:
 
```bash
python3 -m pip install -r requirements.txt
```
 
## Running the Application
 
```bash
python3 main.py
```

This opens the desktop sign-in screen. Create an account, then sign in. To exchange messages in this local demo, create a separate account for each user on the same device. Messages are encrypted for the recipient and signed by the sender. User credentials are stored in `users.json`; encrypted private keys, public keys and message files are stored in the ignored `app_data/` directory. This is a local demonstration and does not send messages across devices or provide a network server.

### Terminal client and relay

The terminal demo uses the same local accounts and cryptography without importing PySide6. First install PyCryptodome if it is not installed yet:

```bash
python3 -m pip install pycryptodome
```

Start the relay in one terminal:

```bash
python3 main.py server
```

Open two more terminals in the project folder and run `python3 main.py client` in each. Create a different account in each client, then use `/send USER message`, `/inbox`, `/users`, and `/quit`. The relay listens only on `127.0.0.1`; messages are encrypted end to end and held in memory until the recipient checks their inbox. This is for same-machine testing, not a network service.
 
## Running Tests
 
Run the full test suite from the project root:
 
```bash
python3 -m unittest discover -s tests -v
```
 
Run only the AES tests:
 
```bash
python3 -m unittest tests.test_aes -v
```
 
## AES Module Usage
 
```python
from src.crypto.aes_cipher import (
    generate_key,
    encrypt_message,
    decrypt_message,
    encrypt_file,
    decrypt_file,
)
 
# Generate a 256-bit AES key (16 or 24 bytes also supported)
key = generate_key(32)
 
# Encrypt and decrypt a message
encrypted = encrypt_message("Hello, Secure Communication!", key)
plaintext = decrypt_message(encrypted, key)
print(plaintext.decode("utf-8"))
 
# Encrypt and decrypt a file
encrypt_file("report.pdf", "report.pdf.enc", key)
decrypt_file("report.pdf.enc", "report_decrypted.pdf", key)
```
 
`encrypt_message` returns a dictionary with `nonce`, `ciphertext` and `tag`. All three values must be kept to decrypt and verify the message. Decryption raises `ValueError` if the key is wrong or the data was modified.
 
Encrypted files are stored as: magic header (`AES-EAX-FILE-V1`) + nonce (16 bytes) + tag (16 bytes) + ciphertext. The tag is verified before any decrypted data is written to disk.
 
## Key Management and Authentication Usage

```python
from src.crypto.aes_cipher import generate_key
from src.security.key_manager import save_key, load_key, generate_dh_keys, get_shared_key
from src.security.authentication import register, login

# Register and log in (users are saved in users.json)
register("alice", "pass123")   # False if the username is taken
login("alice", "pass123")      # True or False

# Save a key encrypted with a password, then load it back
save_key(generate_key(), "alice.key", "pass123")
key = load_key("alice.key", "pass123")

# Diffie-Hellman: each side sends only its public key, both get the same AES key
alice_private, alice_public = generate_dh_keys()
bob_private, bob_public = generate_dh_keys()
shared_key = get_shared_key(alice_private, bob_public)  # == get_shared_key(bob_private, alice_public)
```

Passwords are stored only as a PBKDF2-HMAC-SHA256 hash (600,000 rounds) with a random 16-byte salt per user. Key files are stored as: salt (16 bytes) + nonce (16 bytes) + tag (16 bytes) + AES-EAX ciphertext. `load_key` raises `ValueError` if the password is wrong or the file was changed. Diffie-Hellman uses the 2048-bit group from RFC 3526.

## Security Notes
 
- Keys are generated with a cryptographically secure random generator.
- A fresh nonce is used for every encryption operation.
- Authentication tags are always verified during decryption.
- Private keys and secret keys must be protected from unauthorized access.
- Never commit real keys, passwords or credentials to GitHub.
 
## Development Team
 
Developed by a team of students as part of the CSE461 Cryptography and Security course.
 
## Academic Project
 
- **Course:** CSE461 – Cryptography and Security
- **University:** Ain Shams University
- **Project:** Secure Communication Suite: A Cryptography Application in Python
