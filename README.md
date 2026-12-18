# Personal Password Vault

A small local Node.js app using AES-256-GCM and scrypt.

## Requirements
- Node.js 18 or newer

## Run
```bash
node server.js
```
Open http://127.0.0.1:3000

No npm packages are required.

## Important
- Keep the app local; do not expose port 3000 to the internet or your network.
- Use a unique, strong master passphrase.
- Keep the entire JSON record: salt, nonce, ciphertext, authentication tag, and parameters.
- Losing the master passphrase means losing access to the passwords.
- Back up encrypted records and test recovery.
- This is a learning/personal project, not a professionally audited password manager.
