import base64, json
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization

# Private key is not stored in the repository.
# To generate a license, replace this placeholder with your own secp256r1 private key
# (generate with: openssl ecparam -name prime256v1 -genkey -noout -out private.pem)
PRIVATE_KEY_PEM = b"""-----BEGIN PRIVATE KEY-----
<your secp256r1 private key here>
-----END PRIVATE KEY-----"""

licensee = "Your Name"
product  = "SecureViewer"
issued   = "2026-01-01"

message     = f"{licensee}|{product}|{issued}".encode("utf-8")
private_key = serialization.load_pem_private_key(PRIVATE_KEY_PEM, password=None)
assert isinstance(private_key, ec.EllipticCurvePrivateKey)
signature   = private_key.sign(message, ec.ECDSA(hashes.SHA256()))

lic = {
    "licensee":  licensee,
    "product":   product,
    "issued":    issued,
    "signature": base64.b64encode(signature).decode(),
}

with open("license.lic", "w", encoding="utf-8") as f:
    json.dump(lic, f, ensure_ascii=False, indent=2)

print("license.lic created for:", licensee)
