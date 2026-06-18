# sha3-audit-logger

A multi-user desktop app demonstrating SHA-3 password hashing, tamper-evident audit logging, and periodic session re-authentication.

## Concept

Passwords are stored as **SHA-3 (sha3_256)** hex digests — the plaintext is never saved anywhere. Every user action is appended to a personal log file with a timestamp:

```
2026-05-31 14:22:01 - [alice]: login
2026-05-31 14:22:10 - [alice]: viewed action log
2026-05-31 14:25:01 - [alice]: session lock triggered
2026-05-31 14:25:08 - [alice]: re-authentication passed
```

A background timer triggers a **blocking re-authentication dialog** every 3 minutes. The dialog cannot be dismissed via the X button. After 3 failed attempts the account is deleted and the app exits — simulating a hard lockout policy.

## Features

- User registration and login (SHA-3 hashed passwords in `users.json`)
- Per-user audit log (`logs/<username>.log`)
- View your own log from inside the app
- Display the last 10 characters of your password hash
- Periodic session lock with re-auth challenge
- Account deletion on repeated re-auth failure

## Run

```bash
pip install cryptography
python app.py
```
