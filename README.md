<<<<<<< HEAD
# Digital Signature Verification System

## 🎯 Exact Implementation Following RSA Digital Signature Standards

This system implements the exact digital signature verification flow as specified in cryptographic standards.

## 🔐 How Digital Signatures Work (Theory)

### PART 1: Signature Creation (Sender Side)
```
Document → SHA256 Hash → Encrypt with Private Key → Digital Signature
```

### PART 2: Signature Verification (Your System)
```
Document → SHA256 Hash → New_Hash
Signature → Decrypt with Public Key → Original_Hash

Compare New_Hash == Original_Hash → VALID/TAMPERED
```

## 🚀 Technical Implementation

### 1. Key Generation (Run Once)
```bash
python generate_keys.py
```

**Creates:**
- `keys/private_key.pem` - For signing (kept secret)
- `keys/public_key.pem` - For verification (can be shared)

**Specifications:**
- 🔑 Algorithm: RSA
- 📏 Key Size: 2048 bits
- 🧮 Public Exponent: 65537 (standard)
- 📝 Format: PEM

### 2. Document Signing Process
```python
# Step 1: Load private key
private_key = serialization.load_pem_private_key(key_data, password=None)

# Step 2: Read document
document_data = read_file("document.pdf")

# Step 3: Create signature
signature = private_key.sign(
    document_data,
    padding.PKCS1v15(),      # Standard padding
    hashes.SHA256()          # Hash algorithm
)
```

### 3. Document Verification Process
```python
# Step 1: Load public key
public_key = serialization.load_pem_public_key(key_data)

# Step 2: Read document and signature
document_data = read_file("document.pdf")
signature_data = read_file("signature.sig")

# Step 3: Verify
try:
    public_key.verify(
        signature_data,
        document_data,
        padding.PKCS1v15(),      # Must match signing
        hashes.SHA256()          # Must match signing
    )
    print("✅ VALID - Document is Authentic")
except Exception:
    print("❌ INVALID - Document is Tampered")
```

## 🔄 Complete Flow Diagram

```
SENDER SIDE                    VERIFICATION SIDE
┌─────────────────┐           ┌─────────────────┐
│   Document      │           │   Document      │
│   (Original)    │           │   (Received)    │
└─────────┬───────┘           └─────────┬───────┘
          │                           │
          ▼                           ▼
┌─────────────────┐           ┌─────────────────┐
│  SHA256 Hash    │           │  SHA256 Hash    │
│   (New_Hash)    │           │   (New_Hash)    │
└─────────┬───────┘           └─────────┬───────┘
          │                           │
          ▼                           ▼
┌─────────────────┐           ┌─────────────────┐
│ Private Key     │           │  Public Key     │
│   Encryption     │           │   Decryption     │
└─────────┬───────┘           └─────────┬───────┘
          │                           │
          ▼                           ▼
┌─────────────────┐           ┌─────────────────┐
│ Digital Signature│           │ Original Hash    │
│   (.sig file)    │           │   (Decrypted)    │
└─────────────────┘           └─────────┬───────┘
                                        │
                                        ▼
                              ┌─────────────────┐
                              │   Compare       │
                              │ New_Hash ==     │
                              │ Original_Hash   │
                              └─────────┬───────┘
                                        │
                                        ▼
                              ┌─────────────────┐
                              │    RESULT       │
                              │   ✅ VALID      │
                              │   ❌ TAMPERED   │
                              └─────────────────┘
```

## 🛡️ Security Features

### Why This Works:
1. **Private Key Only** - Only sender can create signatures
2. **Public Key Verification** - Anyone can verify authenticity
3. **Hash Integrity** - Any document change = different hash
4. **Mathematical Guarantee** - RSA encryption is mathematically secure

### Tamper Detection:
- Change 1 character in document → Hash changes → Verification fails ❌
- Modify signature → Decryption fails → Verification fails ❌
- Use wrong public key → Decryption fails → Verification fails ❌

## 📁 Project Structure
```
digital_signature_project/
├── app.py                 # Main Flask application
├── generate_keys.py       # Key generation script
├── keys/                  # RSA key pairs
│   ├── private_key.pem    # Secret signing key
│   └── public_key.pem     # Public verification key
├── uploads/               # Uploaded documents
├── signatures/            # Generated signatures
└── templates/             # HTML templates
    ├── index.html         # Main interface
    ├── verify.html         # Verification page
    └── sign.html          # Signing page
```

## 🔧 Usage Instructions

### 1. Setup Keys
```bash
# Generate RSA key pair
python generate_keys.py
```

### 2. Run Application
```bash
# Start Flask server
python app.py
```

### 3. Use System
1. Open browser to `http://localhost:5000`
2. **Sign Document**: Upload file → Generate signature
3. **Verify Document**: Upload file + signature → Check authenticity

## 🧪 Testing Scenarios

### ✅ Valid Test:
1. Sign document → Get signature file
2. Verify same document + signature → Should show VALID

### ❌ Tampered Test:
1. Sign document → Get signature file
2. Modify document (even 1 character)
3. Verify modified document + original signature → Should show TAMPERED

### ❌ Wrong Signature Test:
1. Sign document A → Get signature A
2. Verify document B + signature A → Should show INVALID

## 🔍 Technical Specifications

### Cryptographic Parameters:
- **Algorithm**: RSA
- **Key Size**: 2048 bits
- **Padding**: PKCS1v15
- **Hash**: SHA-256
- **Encoding**: PEM

### Security Level:
- **RSA-2048**: ~112-bit security equivalent
- **SHA-256**: 256-bit hash output
- **PKCS1v15**: Industry standard padding

## 🎯 Educational Value

This implementation demonstrates:
1. **Asymmetric Cryptography** - Public/private key pairs
2. **Digital Signatures** - Non-repudiation and integrity
3. **Hash Functions** - Document fingerprinting
4. **Cryptographic Standards** - Industry best practices

Perfect for understanding real-world digital signature systems used in:
- ✅ Email security (PGP, S/MIME)
- ✅ Document signing (PDF, Code signing)
- ✅ Financial transactions
- ✅ Software distribution
=======
# digital-signature-project
>>>>>>> 654af04533a4ddfb64a3c8b1bc6e33fabc20af5a
