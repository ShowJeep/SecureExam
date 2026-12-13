
# SecureExam
### Cryptographically Enforced Question Paper Distribution System

SecureExam is a secure web application designed to protect the confidentiality, integrity, authenticity, and non-repudiation of academic examination question papers during transmission from Teachers to Exam Controllers.

The system combines symmetric encryption, public-key cryptography, digital signatures, and cryptographic hash verification to establish a secure examination paper distribution workflow.

---

## 🔐 Key Features & Cryptographic Architecture

- **AES-128 Bulk Payload Encryption**  
  Encrypts examination documents using a randomly generated AES session key, ensuring document confidentiality. Plaintext files are never stored on the server disk.

- **RSA-2048 Key Transport**  
  Protects AES session keys by encrypting them with the recipient Exam Controller's RSA public key.

- **RSA-CRT Decryption Acceleration**  
  Accelerates RSA private-key operations using the Chinese Remainder Theorem (CRT) and precomputed parameters:
  \(d_p\), \(d_q\), and \(q_{\text{inv}}\).

- **ElGamal Digital Signatures**  
  Provides sender authentication and signature-based non-repudiation using cryptographic operations over the multiplicative group \(\mathbb{Z}_p^*\).

- **SHA-256 Digest Verification**  
  Generates cryptographic fingerprints of examination papers to detect unauthorized modifications.

- **Miller–Rabin Primality Testing**  
  Uses probabilistic primality testing to generate large prime numbers for RSA key construction.

- **Security Benchmark Module**  
  Demonstrates the computational difference between factoring weak 48-bit RSA test keys and attempting to factor production-strength 2048-bit RSA keys.

---

## 👥 User Roles & Workflow

### 1. Teacher

The Teacher initiates the secure examination paper distribution process.

1. Selects an examination question paper.
2. Computes its SHA-256 digest \(H\).
3. Signs the digest using an ElGamal private key, producing signature components \((r,s)\).
4. Generates a random AES session key \(K_{\text{AES}}\).
5. Encrypts the examination paper using AES-128.
6. Encrypts the AES session key using the Exam Controller's RSA public key \((n,e)\).
7. Transmits the encrypted payload, wrapped AES key, hash, and digital signature to the server.

### 2. Exam Controller

The Exam Controller receives and verifies examination papers.

1. Receives the encrypted examination paper.
2. Recovers the AES session key using RSA private-key decryption accelerated by CRT.
3. Decrypts the examination paper using AES.
4. Recomputes the SHA-256 digest of the recovered document.
5. Verifies the ElGamal digital signature.
6. Compares the computed digest with the original signed digest.
7. Downloads the examination paper only when all required verification checks succeed.

### 3. Attacker (Security Demonstration Role)

The Attacker role demonstrates the security of public-key encryption.

1. Observes publicly available transmission parameters:
   - Encrypted paper payload \(C_{\text{paper}}\)
   - Encrypted AES key \(C_{\text{key}}\)
   - RSA modulus \(n\)
   - RSA public exponent \(e\)
2. Attempts trial-division factorization against intentionally weak 48-bit RSA test keys.
3. Examines the computational difficulty of recovering factors from 2048-bit production-strength RSA moduli.
4. Compares the results to demonstrate the importance of appropriate RSA key sizes.

---

## 🛠️ Technology Stack

| Component | Technology |
|---|---|
| Backend | Flask / Python |
| Symmetric Encryption | AES-128 |
| Key Transport | RSA-2048 |
| RSA Optimization | Chinese Remainder Theorem |
| Digital Signature | ElGamal |
| Hashing | SHA-256 |
| Prime Generation | Miller–Rabin |
| Frontend | HTML, CSS, Bootstrap |
| Icons | Bootstrap Icons |

---

## ⚙️ Setup & Execution

### Prerequisites

- Python 3.10 or later
- pip
- Git (optional)

### 1. Clone the Repository

```bash
git clone YOUR_REPOSITORY_URL
cd SecureExam
```

### 2. Create a Virtual Environment

```bash
python3 -m venv venv
```

### 3. Activate the Environment

**Linux / macOS**

```bash
source venv/bin/activate
```

**Windows**

```bash
venv\Scripts\activate
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Start the Application

```bash
python app.py
```

### 6. Access SecureExam

Open the application using the local address displayed by the Flask development server.

---

## 🛡️ Security Objectives

SecureExam is designed around four primary security objectives:

| Security Property | Implementation |
|---|---|
| Confidentiality | AES encryption and RSA key transport |
| Integrity | SHA-256 digest verification and AES-GCM authentication |
| Authentication | ElGamal digital signatures |
| Non-repudiation | Verification of the sender's digital signature |

---

## ⚠️ Security Notes

- Use authenticated encryption such as AES-GCM with securely generated nonces.
- Protect private keys and never expose them through frontend templates.
- Use cryptographically secure random number generation.
- Validate uploaded files and enforce appropriate size restrictions.
- Use HTTPS for production deployments.
- Store cryptographic secrets securely.
- Use sufficiently strong RSA parameters for production.
- Ensure signature verification is performed against a trusted, authenticated sender public key.
- Treat the Attacker module strictly as a controlled educational demonstration.

---

## 🎯 Project Goal

The primary goal of SecureExam is to demonstrate how modern cryptographic techniques can be integrated into an academic examination distribution system to reduce unauthorized disclosure, document tampering, and impersonation risks.

The project also provides an educational environment for understanding encryption, digital signatures, key management, and public-key cryptanalysis.
