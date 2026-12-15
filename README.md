# Secure Communication Suite

A Python-based cryptography application developed as part of the **CSE461 – Cryptography and Security** course at Ain Shams University.

## Project Overview

The Secure Communication Suite aims to provide a secure way to exchange messages using cryptographic techniques.

The application combines symmetric encryption, public-key cryptography, hashing, key management, and authentication to demonstrate how secure communication systems protect data and verify users.

## Features

The project includes the following security components:

- **AES Encryption:** Symmetric encryption using AES-256 in EAX mode, providing confidentiality and message authentication.
- **RSA Cryptography:** Public-key encryption and decryption.
- **SHA-256 Hashing:** Cryptographic hashing for data integrity.
- **Key Management:** Secure key generation, storage, and management.
- **Authentication:** User authentication mechanisms.
- **Secure Communication:** Integration of cryptographic components into a unified application.

*Note: Individual components are developed and integrated by different team members.*

## Technologies Used

- Python 3
- PyCryptodome
- Git and GitHub
- Python unittest framework

## Project Structure

```text
Secure-Communication-Suite/
│
├── src/
│   ├── crypto/
│   │   ├── aes_cipher.py
│   │   ├── rsa_crypto.py
│   │   └── hashing.py
│   │
│   ├── security/
│   │   ├── key_manager.py
│   │   └── authentication.py
│   │
│   ├── services/
│   │   ├── message_service.py
│   │   └── secure_transport.py
│   │
│   ├── interface/
│   │   └── cli.py
│   │
│   └── utils/
│       ├── exceptions.py
│       └── serialization.py
│
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── test_aes.py
│   ├── test_rsa.py
│   ├── test_hashing.py
│   ├── test_authentication.py
│   └── test_key_manager.py
│
├── docs/
│   ├── project_plan.md
│   └── architecture.md
│
├── main.py
├── requirements.txt
├── README.md
└── .gitignore
```

## Installation

### 1. Clone the repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd Secure-Communication-Suite
```

### 2. Create a virtual environment (recommended)

```bash
python3 -m venv venv
```

Activate it:

**macOS / Linux:**

```bash
source venv/bin/activate
```

**Windows:**

```bash
venv\Scripts\activate
```

### 3. Install dependencies

```bash
python3 -m pip install -r requirements.txt
```

## Running the Application

Once the application is integrated, run:

```bash
python3 main.py
```

## Running Tests

To run the complete test suite:

```bash
python3 -m unittest discover -s tests -v
```

To run AES tests individually:

```bash
python3 -m unittest tests.test_aes -v
```

## AES Module Usage

The AES module supports key generation, encryption, and authenticated decryption.

Example:

```python
from src.crypto.aes_cipher import (
    generate_key,
    encrypt_message,
    decrypt_message
)

# Generate a 256-bit AES key
key = generate_key(32)

# Encrypt a message
message = "Hello, Secure Communication!"
encrypted_data = encrypt_message(message, key)

# Decrypt the message
decrypted_message = decrypt_message(encrypted_data, key)

print(decrypted_message.decode("utf-8"))
```

AES-EAX produces a nonce, ciphertext, and authentication tag. These values must all be retained to decrypt and verify the message successfully.

## Security Notes

- Cryptographic keys should be generated using secure random number generation.
- AES-EAX uses a fresh nonce for every encryption operation.
- Authentication tags must be verified during decryption.
- Private keys and secret keys must be protected from unauthorized access.
- Never commit real secret keys, passwords, or sensitive credentials to GitHub.

## Development Team

Developed by a team of four students as part of the CSE461 Cryptography and Security course at Ain Shams University.

## Academic Project

**Course:** CSE461 – Cryptography and Security  
**University:** Ain Shams University  
**Project:** Secure Communication Suite: A Cryptography Application in Python

