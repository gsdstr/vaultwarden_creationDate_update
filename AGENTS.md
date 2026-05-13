# Agent Context: Vaultwarden Cryptography

This file provides critical context for any autonomous agent working with this repository, specifically detailing the cryptographic quirks of the Vaultwarden/Bitwarden ecosystem.

## 1. Master Password Verification (Server-Side Quirks)
Vaultwarden does not hash the raw binary of the client's derived hash. Instead, it processes it as a Base64 string.
**The exact verification flow:**
1. `MasterKey` = `PBKDF2(password_utf8, lowercase(trim(email))_utf8, client_iterations, 32, SHA256)`
2. `MasterPasswordHash` = `PBKDF2(MasterKey, password_utf8, 1, 32, SHA256)`
3. `MasterPasswordHashB64` = Base64 encode `MasterPasswordHash`
4. `FinalDatabaseHash` = `PBKDF2(MasterPasswordHashB64_utf8, server_salt, server_iterations, 32, SHA256)`

*Failure to base64-encode the intermediate hash before the final PBKDF2 step will result in authentication failures.*

## 2. Key Expansion (HKDF Quirks)
Bitwarden's implementation of HKDF **omits the HKDF-Extract step** for expanding the Master Key and Account Symmetric Key. 
* Native Node.js `crypto.hkdfSync` performs both Extract and Expand, meaning it will generate incorrect keys if used out-of-the-box.
* **To expand keys correctly**, you must manually implement the HKDF-Expand step: `HMAC-SHA256(PRK, info + 0x01)`.
* Example Implementation:
  ```javascript
  function hkdfExpand(prk, info) {
      const hmac = crypto.createHmac('sha256', prk);
      hmac.update(Buffer.from(info, 'utf8'));
      hmac.update(Buffer.from([1]));
      return hmac.digest().slice(0, 32); // 32 bytes for SHA256
  }
  const encKey = hkdfExpand(masterKey, 'enc');
  const macKey = hkdfExpand(masterKey, 'mac');
  ```

## 3. Account Symmetric Key Handling
The Account Symmetric Key (`akey` in the `users` table) is encrypted using the Master Encryption Key and MAC Key derived from the Master Password.
Once decrypted (using Type 2 string decryption), the resulting value is a **64-byte raw binary Buffer**.
* **CRITICAL:** Do *not* pass this buffer through HKDF-Expand again to get the user's encryption and MAC keys.
* The decrypted `akey` *is* the combination of the two keys. You simply slice it:
  ```javascript
  const userEncKey = accountSymmetricKeyBuffer.slice(0, 32);
  const userMacKey = accountSymmetricKeyBuffer.slice(32);
  ```

## 4. Cipher Decryption (Type 2)
Encrypted strings starting with `2.` use AES-256-CBC with HMAC-SHA256.
Format: `2.IV_B64|Ciphertext_B64|MAC_B64`
* MAC is calculated over `IV_Bytes + Ciphertext_Bytes`.
* Decryption uses `encKey` and the IV.
* Integrity is verified by comparing the calculated MAC against the provided MAC using the `macKey`.

## 5. UUID Matching
The `id` field in standard Bitwarden JSON exports perfectly matches the `uuid` column in the Vaultwarden SQLite database (e.g., `15ca489b-9d1a-4d60-a81d-aebd00d19e78`). They can be joined directly.
