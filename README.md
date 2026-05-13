# Vaultwarden Decoder & Date Updater

Provide AS IS. Use at your own risk.

Vaultwarden version 1.36.0, with SQLite3 DB.

This project provides tools to interact directly with a local Vaultwarden/Bitwarden SQLite database (`db.sqlite3`). The primary goal was to decode the encrypted cipher `name` fields directly from the database and eventually update the `creationDate` metadata based on an external unencrypted JSON export.

## Scripts

### 1. `verify_password.js`

This script verifies that the provided master password correctly matches the stored hash in the Vaultwarden database. It perfectly mimics the complex 3-step hashing process used by Vaultwarden:

1. **Client-Side PBKDF2 (Master Key)**: Derives a 32-byte key using the password and the normalized email (lowercase + trimmed) as the salt.
2. **Client-Side PBKDF2 (Auth Hash)**: Hashes the password using the Master Key as the secret, using 1 iteration, resulting in the Master Password Hash.
3. **Server-Side PBKDF2**: Vaultwarden uniquely receives the Master Password Hash as a **Base64 string**, and then hashes the _UTF-8 text characters of that Base64 string_ using the server salt and server iterations to produce the final database hash.

**Usage:**

```bash
node verify_password.js
```

### 2. `decode_vault.js`

This script reads the encrypted cipher names from the database and decrypts them. It handles Bitwarden's "Type 2" symmetric string encryption (AES-256-CBC with HMAC-SHA256).

**Key Discovery (HKDF Quirk):**
During development, we discovered a crucial difference between standard Node.js HKDF and Bitwarden's implementation. Native `crypto.hkdfSync` performs both HKDF-Extract and HKDF-Expand. However, because the Master Key is already cryptographically strong (from PBKDF2), Bitwarden **skips the Extract step** and feeds the Master Key directly into HKDF-Expand. `decode_vault.js` implements a custom HKDF-Expand function to match this behavior perfectly.

**Process:**

1. Derives the Master Key (PBKDF2).
2. Expands the Master Key into `encKey` and `macKey` (Custom HKDF-Expand).
3. Decrypts the Account Symmetric Key (`akey`).
4. Expands the Account Symmetric Key into `userEncKey` and `userMacKey`.
5. Iterates through the `ciphers` table, validating the MAC and decrypting the `name` field.

**Usage:**

```bash
node decode_vault.js
```

### 3. `uniquify_names.js`

When importing items into Vaultwarden, UUIDs might be lost or regenerated. Because of this, we have to match database items with the exported JSON items by their `name`. However, users often have multiple logins with the same name (e.g., `google.com`).

This script parses the `bitwarden_export.json` file and appends sequential numbers to duplicate names (e.g., `google.com`, `google.com (1)`, `google.com (2)`). This ensures a 1:1 deterministic mapping between the JSON and the database during the update phase.

**Usage:**

```bash
node uniquify_names.js
```

### 4. `update_creation_dates.js`

The final script that achieves the project's primary goal. It connects to the SQLite database, decrypts all cipher names, handles duplicate names using the exact same sequencing logic as `uniquify_names.js`, matches them against the JSON export, and updates the `created_at` and `updated_at` timestamps in the database via a temporary SQL batch execution.

**Usage:**

```bash
node update_creation_dates.js
```
