# Python Security Demos

A collection of small Python apps demonstrating common software security patterns: encryption, hashing, audit logging, and asymmetric license verification.

Each demo is self-contained with a tkinter GUI and no external dependencies beyond `cryptography`.

## Projects

| Project | Concept | Key tech |
|---------|---------|----------|
| [fernet-vault](./fernet-vault/) | Password-derived file encryption | PBKDF2 + Fernet/AES |
| [sha3-audit-logger](./sha3-audit-logger/) | Session management + audit logging | SHA-3, per-user log files |
| [ecc-license-demo](./ecc-license-demo/) | ECDSA-signed software licensing | ECC secp256r1, Demoware model |

## Requirements

```bash
pip install cryptography
```

`tkinter` ships with Python. On Linux you may need:

```bash
sudo apt install python3-tk
```
