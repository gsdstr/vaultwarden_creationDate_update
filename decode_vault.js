const crypto = require('crypto');
const { execSync } = require('child_process');
const readline = require('readline');

const DB_PATH = "/Users/gsdstr/hub/0_projects/vaultwarden_creationDate_update/db.sqlite3";

function runSql(sql) {
    try {
        const output = execSync(`sqlite3 -json "${DB_PATH}" "${sql}"`).toString();
        return JSON.parse(output || "[]");
    } catch (e) {
        console.error("Error running SQL:", e.message);
        return [];
    }
}

function decryptType2(encryptedStr, encKey, macKey) {
    if (!encryptedStr.startsWith("2.")) return null;

    try {
        const parts = encryptedStr.substring(2).split("|");
        const iv = Buffer.from(parts[0], 'base64');
        const ciphertext = Buffer.from(parts[1], 'base64');
        const mac = Buffer.from(parts[2], 'base64');

        // Verify MAC
        const hmac = crypto.createHmac('sha256', macKey);
        hmac.update(Buffer.concat([iv, ciphertext]));
        const calculatedMac = hmac.digest();

        if (!crypto.timingSafeEqual(mac, calculatedMac)) {
            console.error("MAC verification failed");
            return null;
        }

        // Decrypt
        const decipher = crypto.createDecipheriv('aes-256-cbc', encKey, iv);
        decipher.setAutoPadding(true);
        let decrypted = decipher.update(ciphertext);
        decrypted = Buffer.concat([decrypted, decipher.final()]);

        return decrypted;
    } catch (e) {
        // console.error("Decryption error:", e.message);
        return null;
    }
}

function deriveMasterKey(password, email, kdfType, iterations, memory, parallelism) {
    const passwordBuf = Buffer.from(password, 'utf8');
    const normalizedEmail = email.toLowerCase().trim();
    
    if (kdfType === 0) { // PBKDF2
        const salt = Buffer.from(normalizedEmail, 'utf8');
        return crypto.pbkdf2Sync(passwordBuf, salt, iterations, 32, 'sha256');
    } else if (kdfType === 1) { // Argon2
        console.error("Argon2 is not supported in this script yet. Please use PBKDF2 or install an Argon2 library.");
        process.exit(1);
    } else {
        throw new Error(`Unknown KDF type: ${kdfType}`);
    }
}

// Bitwarden skips HKDF-Extract for the master key and directly uses it as PRK for HKDF-Expand
function expandKey(masterKey) {
    function hkdfExpand(prk, info) {
        const hmac = crypto.createHmac('sha256', prk);
        hmac.update(Buffer.from(info, 'utf8'));
        hmac.update(Buffer.from([1]));
        return hmac.digest().slice(0, 32);
    }

    const encKey = hkdfExpand(masterKey, 'enc');
    const macKey = hkdfExpand(masterKey, 'mac');
    return { encKey, macKey };
}

const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
    terminal: true
});

rl.question('Enter Vaultwarden master password: ', (password) => {
    rl.close();
    console.log("\nStarting decryption...");

    const users = runSql("SELECT uuid, email, client_kdf_type, client_kdf_iter, client_kdf_memory, client_kdf_parallelism, akey FROM users LIMIT 1");
    if (users.length === 0) {
        console.error("No user found in database.");
        return;
    }

    const user = users[0];
    const { uuid: userUuid, email, client_kdf_type: kdfType, client_kdf_iter: iterations, akey } = user;

    console.log(`User: ${email}`);
    
    try {
        const masterKey = deriveMasterKey(password, email, kdfType, iterations);
        const { encKey: masterEncKey, macKey: masterMacKey } = expandKey(masterKey);

        // Decrypt Account Symmetric Key
        const userKeyFull = decryptType2(akey, masterEncKey, masterMacKey);
        if (!userKeyFull) {
            console.error("Failed to decrypt account symmetric key. Incorrect password?");
            return;
        }

        const userEncKey = userKeyFull.slice(0, 32);
        const userMacKey = userKeyFull.slice(32);

        console.log("\nDecoded Ciphers (Names):");
        console.log("-".repeat(50));

        const ciphers = runSql(`SELECT uuid, name FROM ciphers WHERE user_uuid = '${userUuid}'`);
        
        ciphers.forEach(c => {
            const decodedName = decryptType2(c.name, userEncKey, userMacKey);
            if (decodedName) {
                console.log(`ID: ${c.uuid} | Name: ${decodedName.toString('utf8')}`);
            } else {
                console.log(`ID: ${c.uuid} | Name: [FAILED TO DECODE]`);
            }
        });

    } catch (e) {
        console.error("An error occurred:", e);
    }
});
