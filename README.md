# `trezor-ca`

Tool for deriving Certificate Authorities from Trezor hardware wallets and signing Certificate Signing Requests.

## Requirements

- Python 3.11+
- Trezor hardware wallet
- OpenSSL (for creating CSRs)

## Installation

```bash
pipx install git+https://github.com/webstrand/trezor-ca.git
```
or

```bash
git clone https://github.com/webstrand/trezor-ca.git
cd trezor-ca
pipx install -e .
```

## Quick Example

```bash
# Create a Certificate Authority by securely deriving a private key on your Trezor
# wallet. You may use any valid URI for the identity, but the protocol must be gpg://
trezor-ca derive-ca "gpg://user@example.com:443" > ca.crt

# 2. Create example.key and example.csr (the certificate signing request) to configure
# what properties the final signed certificate will have
./example-csr.conf

# 3. Sign the CSR using the tool to obtain a valid certificate
trezor-ca sign-csr mycompany-ca.crt example.csr > example.crt
```

### 4. Verify the certificate

```bash
# Check out the certificate details
openssl x509 -in example.crt -text -noout

# Verify it was signed by your private CA
openssl verify -CAfile ca.crt example.crt
```

## Identity Format

Use `gpg://` URIs to specify the key derivation path:

- `gpg://ca@example.com:443/root`
- `gpg://admin@internal.corp:8443/intermediate`
- `gpg://service@api.company.com/server?index=2`

Different identities generate different keys, so use consistent identities for the same CA.
