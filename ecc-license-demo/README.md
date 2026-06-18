# ecc-license-demo

A demo of the Demoware software distribution model with ECDSA-signed license file activation.

## Concept

The app ships in demo mode with restricted functionality. To unlock it, the user loads a `.lic` file. The application verifies the file's **ECDSA signature** (secp256r1, SHA-256) against an embedded public key. Any modification to any field of the license file — including the licensee name or date — invalidates the signature.

```
Developer side                      User side
──────────────                      ─────────
private key                         app (embeds public key only)
    │                                   │
    ▼                                   ▼
signs payload ──► license.lic ──► verify signature ──► unlock
```

This is the same pattern used by real software licensing systems.

## Demo vs. activated

| Feature | Demo | Activated |
|---------|------|-----------|
| View document | ✅ (truncated) | ✅ (full) |
| Edit document | ❌ | ✅ |
| Change password | ❌ | ✅ |

## Run

```bash
pip install cryptography
python app.py
```

A sample `license.lic` is included in the releases. To generate your own (requires the private key):

```bash
# edit licensee / issued in generate_license.py first
python generate_license.py
```

## License file format

```json
{
  "licensee": "Alice",
  "product":  "SecureViewer",
  "issued":   "2026-01-01",
  "signature": "<base64-encoded ECDSA signature over 'licensee|product|issued'>"
}
```

The private key is **not** stored in this repository.
