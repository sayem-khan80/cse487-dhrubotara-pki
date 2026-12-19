# Dhrubotara Diagnostics — PKI and Secure Communication

## Project Overview

Dhrubotara Diagnostics is a university cybersecurity project that designs and demonstrates a two-tier Public Key Infrastructure (PKI) for a fictional diagnostic-services organization. The implementation uses an offline Root Certificate Authority (Root CA) and an Issuing (Intermediate) CA to establish certificate-based trust for servers, branch clients, and digitally signed diagnostic reports.

The repository contains the implementation, test scripts, supporting documentation, and evidence collected during the project. It is an educational lab implementation, not a production medical-records platform.

## Objectives

- Design a two-tier CA hierarchy and establish certificate trust.
- Issue and validate server, client, and PDF-signing certificates.
- Secure client-server communication with TLS and mutual TLS (mTLS).
- Demonstrate certificate revocation checking with a Certificate Revocation List (CRL).
- Protect diagnostic-report integrity and authenticity with digital signatures.
- Exercise security controls through positive and negative tests.
- Explore token-backed CA operations, post-quantum cryptography, and certificate-transparency/policy-validation concepts in isolated extensions.

## Architecture and Security Controls

### Two-tier PKI

- **Root CA:** Trust anchor for the PKI hierarchy; intended to be kept offline.
- **Issuing CA:** Issues end-entity certificates under the Root CA.
- **End-entity certificates:** Used for the HTTPS server, branch clients, and PDF/report signing.

### Secure communication

- The server requires a client certificate (`CERT_REQUIRED`) for mTLS.
- The server configuration sets TLS 1.2 as the minimum protocol version and restricts TLS 1.2 cipher selection to ECDHE with AES-GCM or ChaCha20 suites.
- TLS 1.3 remains available through the TLS implementation's supported defaults.
- Certificate-chain validation and CRL checking are configured on the server.

### Revocation and report integrity

- CRL-based certificate revocation checks are demonstrated.
- The report-signing component demonstrates digital signing and verification of diagnostic report files.
- The portal/API provides a demonstration interface for authenticated branch-client interactions.

## Implemented Extensions

- **EX2 — Token-backed CA demonstration:** SoftHSM2-based token-backed CA workflow and verification evidence.
- **EX3 — Post-quantum cryptography demonstration:** ML-DSA-65 public-key artifact and demonstration materials.
- **EX4 — CA policy and transparency work:** Isolated test-CA artifacts, main-CA integration test artifacts, CSR/policy hardening, and transparency evidence.

These extensions are demonstrations and should not be interpreted as a complete production deployment of a hardware security module, post-quantum TLS, or a globally distributed certificate-transparency service.

## Security Testing and Verification

The repository includes test code and evidence for:

- Successful mTLS client authentication.
- Rejection of missing or untrusted client certificates.
- Certificate revocation validation.
- Certificate expiry validation.
- TLS 1.0 and TLS 1.1 downgrade rejection.
- Legacy TLS 1.2 cipher negotiation testing.
- API/client authorization and negative test scenarios.
- Digital-signature verification.
- Certificate-expiry auditing.

### Utility scripts

Run commands from the repository root.

```bash
# Audit the configured certificate set and report expiry warnings
./scripts/check_expiry.sh

# Test legacy protocol and weak-cipher negotiation
# Start the server in another terminal first:
python3 server/mtls_server.py
./scripts/test_downgrade.sh
```

The downgrade test script reports OpenSSL handshake output. Interpret the result together with the server configuration and test conditions; a failed handshake alone does not identify the precise cause.

## Technology Stack

- Ubuntu Linux
- OpenSSL
- Python 3 and Python's `ssl` module
- `cryptography` Python package
- SoftHSM2 (EX2 demonstration)
- ML-DSA-65 artifact/demo (EX3)
- HTML, CSS, and JavaScript for the portal
- Bash and OpenSSL CLI for security audit/test scripts
- Git and GitHub for version control and collaboration

## Repository Structure

| Directory | Purpose |
|---|---|
| `architecture/` | PKI architecture and design material |
| `branches/` | Branch-related material |
| `client/`, `client02/` | Branch client certificates/configuration and mTLS clients |
| `docs/` | Supporting documentation |
| `evidence/` | Test and implementation evidence |
| `issuing-ca/` | Issuing CA public artifacts and CA workspace |
| `lab/` | Isolated EX2, EX3, and EX4 demonstrations |
| `portal/` | User-facing portal |
| `public-pki/` | Public certificates and certificate chains |
| `relay/` | Communication relay components |
| `report/` | Project report materials |
| `report-signer/` | PDF/report signing component |
| `resources/` | Supporting resources |
| `root-ca/` | Root CA workspace and public artifacts |
| `scripts/` | Audit and test automation |
| `server/` | HTTPS/mTLS server |
| `tests/` | Positive and negative security tests |
| `transparency/` | Transparency logging and certificate-policy validation |

## Team

This project was developed by a five-member student team. Individual names, contributions, and task ownership should be recorded in the submitted project report.

## Security and Handling Notes

- Never commit private keys, CA passphrases, passwords, API tokens, or other credentials.
- Keep Root CA and Issuing CA private keys protected and offline/backed up according to the team's key-management procedure.
- Public certificates, certificate chains, CSRs, and CRLs may be included when they contain no sensitive information.
- Review evidence and logs before publication to ensure they do not disclose PINs, passphrases, personal data, or operational secrets.
- This repository is an academic demonstration. A production deployment would require additional operational controls, independent security review, formal key ceremonies, hardened hosting, monitoring, and privacy/legal review.

## Project Status

Core implementation, security-test scripts, TLS hardening, GitHub synchronization, and a newly generated encrypted backup have been completed and locally verified by the project team. The repository's evidence and report should be treated as the authoritative record of the tests actually performed.
