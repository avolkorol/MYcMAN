# MYcMAN - Password Manager

A secure command-line password manager using libsodium for encryption.

## Build and Run

Build command:
```bash
g++ -o run main.cpp -lncurses -lsodium
```

Run command:
```bash
./run
```

## Workflow

### First Run
1. Program detects first run and prompts for master password creation
2. Master password must be 10-30 characters with at least one uppercase letter and one special character
3. Generates a random 256-bit master key
4. Derives encryption key from master password + random salt using Argon2 (KDF)
5. Encrypts master key using ChaCha20-Poly1305 (via crypto_secretbox)
6. Stores salt in `res/salt` and encrypted master key in `res/master_key`

### Subsequent Runs
1. User enters master password (up to 3 attempts)
2. Program verifies password by attempting to decrypt stored master key
3. If successful, access granted to password manager

### Add Password
1. User provides service/website name, username, and password
2. Entry is encrypted using master password (derives key from password + salt)
3. Encrypted entry stored in `res/passwords/` directory as individual files

### Lookup Password
1. Program lists all stored services
2. User selects service by name or number
3. Encrypted entry is decrypted using master password
4. Service, username, and password are displayed

## Security Features
- Argon2 key derivation for password hashing
- ChaCha20-Poly1305 authenticated encryption
- Random salt and nonce for each encryption
- Master password verification before access
- Sensitive data cleared from memory after use