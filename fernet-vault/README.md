# fernet-vault

A minimal demo of password-derived file encryption using PBKDF2 + Fernet.

## Concept

The password is never stored. Instead it is used to derive an AES encryption key via **PBKDF2-HMAC-SHA256** (200 000 iterations, random 16-byte salt). The file is encrypted with **Fernet** (AES-128-CBC + HMAC-SHA256). Authentication and decryption are the same operation — a wrong password produces a wrong key, which Fernet rejects via its HMAC integrity check.

On password change a new salt is generated and the file is fully re-encrypted, permanently invalidating the old password.

```
password + salt ──PBKDF2──► key ──Fernet──► encrypted file
```

## Features

- Wrong password: error message with remaining attempts counter
- 3 failed attempts: 15-second timed lockout
- Password change: re-encrypts the file under a new key + new salt
- Password validation: configurable complexity rules (Latin + Cyrillic + digit in this demo)

## Run

```bash
pip install cryptography
python app.py
```

Default password: **Доступ1A**
