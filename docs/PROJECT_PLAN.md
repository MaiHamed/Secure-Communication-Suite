# Project Plan

**Project:** Secure Communication Suite: A Cryptography Application in Python  
**Course:** CSE461 Cryptography and Security, Fall 2026  
**Institution:** Ain Shams University, Faculty of Engineering, Computer and Systems Engineering Department  
**Version:** 1.1, 18 December 2026

## 1. Purpose

This plan defines what the project delivers, how the work is divided into phases, who is responsible for each part, and how the team decides that the work is complete. It is a Phase 1 deliverable, together with the [Software Requirements Specification](SRS.md) and the [System Design](SYSTEM_DESIGN.md).

## 2. Objectives

1. Protect the confidentiality and integrity of messages and files with an authenticated block cipher.
2. Deliver message keys to the right recipient, and prove who wrote a message, with public key cryptography.
3. Store passwords and private keys so that a stolen disk does not reveal them directly.
4. Carry messages between clients over a network service that is protected by TLS and cannot read them.
5. Show, through repeatable tests, that the suite works and that it rejects wrong keys and modified data.

## 3. Scope

| In scope | Out of scope |
|---|---|
| AES-EAX encryption of text and files | Production deployment, monitoring, and high availability |
| RSA key wrapping and digital signatures | A public certificate authority or independent proof of identity at registration |
| SHA-256 hashing and integrity checks | Forward secrecy and automatic key rotation |
| Password login, encrypted key storage, Diffie-Hellman key agreement | Message queues that survive a relay restart |
| Desktop application with a local mailbox | Network transport for the desktop application |
| Terminal client and TLS relay | Rate limiting and denial-of-service protection |

## 4. Phases, deliverables, and status

Dates are taken from the commit history of the repository.

| Phase | Deliverables | Location | Date | Status |
|---|---|---|---|---|
| 1. Design and planning | Project plan, requirements specification, system design | `docs/` | Finalised 18 Dec 2026 | Complete |
| 2. Cryptographic modules | Block cipher, public key, and hashing modules with tests | `src/crypto/` | 15–16 Dec 2026 | Complete |
| 3. Key management and authentication | Key manager and authentication modules with tests | `src/security/` | 15 Dec 2026 | Complete |
| 4. Integration and testing | Message service, desktop application, TLS relay, test cases, test results | `src/services/`, `src/interface/`, `tests/`, [Test Report](TESTING.md) | 16–18 Dec 2026 | Complete |

## 5. Team and responsibilities

| Member | Student ID | Contribution |
|---|---|---|
| Mai Hamed | [ID] | AES module, desktop application, terminal client and TLS relay, documentation |
| Maryam Hamdy | [ID] | RSA module, hashing module, first integration of the modules |
| Kareem [surname] | [ID] | Key management module, authentication module, and their tests |
| Rana Tarek | [ID] | Package structure and project dependencies |

## 6. Working practices

- **Version control.** All code is kept in Git and hosted on GitHub. Feature work was done on separate branches, such as `gui` and `feature/member-4-pyside-flask`, and the latter was merged through pull request #1.
- **Testing.** Every cryptographic and security module has its own test file. The full suite runs with a single command.
- **Secrets.** Private keys, key files, `users.json`, and `app_data/` are listed in `.gitignore`, so that credentials are not committed.
- **Code reviews and meetings.** [Add the dates of the team's meetings and reviews, and the main decision from each.]

## 7. Risks

| Risk | Effect | Response |
|---|---|---|
| Incorrect use of a cryptographic primitive | Data appears protected but is not | Use an established library (PyCryptodome), authenticated modes only, and tests that tamper with data |
| Modules built separately do not fit together | Late integration failures | Fixed function interfaces for each module, and an integration test of the whole message path |
| Someone registers another person's username first | Impersonation on the relay | Documented limitation; users should compare key fingerprints in person |
| The relay restarts | Undelivered messages are lost | Documented limitation; a persistent queue is future work |
| Keys or passwords are committed by mistake | Credentials are exposed | `.gitignore` rules and a check of `git status` before each commit |

## 8. Acceptance criteria

The project is accepted when all of the following are true:

1. Every functional requirement in the [SRS](SRS.md) is implemented and has recorded evidence.
2. The full automated test suite passes.
3. Two clients can exchange an encrypted, signed message through the TLS relay.
4. Known limitations are documented.

All four conditions were met on 18 December 2026. The evidence is in the [Test Report](TESTING.md).
