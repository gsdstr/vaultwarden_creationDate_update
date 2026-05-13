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

function askPassword(query) {
    const rl = readline.createInterface({
        input: process.stdin,
        output: process.stdout
    });

    return new Promise(resolve => {
        rl.question(query, password => {
            rl.close();
            resolve(password);
        });
        // Override stdout to hide password
        rl._writeToOutput = (string) => {
            if (string.trim().length > 0 && !string.includes(query)) {
                rl.output.write("*");
            } else {
                rl.output.write(string);
            }
        };
    });
}

async function main() {
    const password = await askPassword('Enter Vaultwarden master password to verify: ');
    console.log("\n\nVerifying password against database...");

    const users = runSql("SELECT email, client_kdf_type, client_kdf_iter, hex(password_hash) as password_hash_hex, hex(salt) as salt_hex, password_iterations FROM users LIMIT 1");
    if (users.length === 0) {
        console.error("No user found.");
        return;
    }

    const { email, client_kdf_type, client_kdf_iter, password_hash_hex, salt_hex, password_iterations } = users[0];
    
    const storedHash = Buffer.from(password_hash_hex, 'hex');
    const salt = Buffer.from(salt_hex, 'hex');

    try {
        // Step 1: Derive Master Key (Client Side)
        const masterKey = crypto.pbkdf2Sync(
            Buffer.from(password, 'utf8'),
            Buffer.from(email.toLowerCase().trim(), 'utf8'),
            client_kdf_iter,
            32,
            'sha256'
        );

        // Step 2: Derive Master Password Hash (Client Side)
        // Bitwarden uses the password and Master Key to derive the hash sent to the server.
        const masterPasswordHash = crypto.pbkdf2Sync(
            masterKey,
            Buffer.from(password, 'utf8'),
            1,
            32,
            'sha256'
        );

        // Step 3: Server Side Hashing (Vaultwarden)
        // Vaultwarden receives the hash as a Base64 string, and then hashes the UTF-8 bytes of that string!
        const masterPasswordHashB64 = masterPasswordHash.toString('base64');
        const finalHash = crypto.pbkdf2Sync(
            Buffer.from(masterPasswordHashB64, 'utf8'),
            salt,
            password_iterations,
            32,
            'sha256'
        );

        console.log("\nComparison Results:");
        console.log("-------------------");
        console.log("Email:           ", email);
        console.log("Stored Salt (len):", salt.length);
        console.log("Stored Hash (len):", storedHash.length);
        console.log("Calculated (len): ", finalHash.length);
        
        if (crypto.timingSafeEqual(storedHash, finalHash)) {
            console.log("\n✅ SUCCESS: Password is CORRECT!");
        } else {
            console.log("\n❌ FAILURE: Password is INCORRECT.");
            console.log("Calculated Hash (B64):", finalHash.toString('base64'));
            console.log("Stored Hash (B64):    ", storedHash.toString('base64'));
        }

    } catch (e) {
        console.error("An error occurred during verification:", e);
    }
}

main();
