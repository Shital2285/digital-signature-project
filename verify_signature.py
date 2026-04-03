from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import serialization

# Load public key
with open("public_keys/public_key.pem", "rb") as f:
    public_key = serialization.load_pem_public_key(f.read())

# Load file
with open("uploads/document.txt", "rb") as f:
    message = f.read()

# Load signature
with open("signatures/signature.sig", "rb") as f:
    signature = f.read()

# Verify
try:
    public_key.verify(
        signature,
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    print("✅ Signature is VALID")
except Exception:
    print("❌ Signature is INVALID")