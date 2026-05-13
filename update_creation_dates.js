const crypto = require('crypto');
const fs = require('fs');
const readline = require('readline');
const { execSync } = require('child_process');

const DB_PATH = "/Users/gsdstr/hub/0_projects/vaultwarden_creationDate_update/db.sqlite3";
const JSON_PATH = "/Users/gsdstr/hub/0_projects/vaultwarden_creationDate_update/bitwarden_export.json";

const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
});

function question(query) {
    return new Promise(resolve => rl.question(query, resolve));
}

function deriveMasterKey(password, email, kdfType, iterations, memory, parallelism) {
    const passwordBuf = Buffer.from(password, 'utf8');
    const normalizedEmail = email.toLowerCase().trim();
    
    if (kdfType === 0) { // PBKDF2
        const salt = Buffer.from(normalizedEmail, 'utf8');
        return crypto.pbkdf2Sync(passwordBuf, salt, iterations, 32, 'sha256');
    } else {
        throw new Error(`KDF type ${kdfType} not supported`);
    }
}

function hkdfExpand(prk, info) {
    const hmac = crypto.createHmac('sha256', prk);
    hmac.update(Buffer.from(info, 'utf8'));
    hmac.update(Buffer.from([1]));
    return hmac.digest().slice(0, 32);
}

function expandKey(masterKey) {
    const encKey = hkdfExpand(masterKey, 'enc');
    const macKey = hkdfExpand(masterKey, 'mac');
    return { encKey, macKey };
}

function decryptType2(encryptedStr, encKey, macKey) {
    try {
        const parts = encryptedStr.split('.');
        if (parts[0] !== '2') {
            console.error("Not type 2 string:", parts[0]);
            return null;
        }
        
        const data = parts[1].split('|');
        const iv = Buffer.from(data[0], 'base64');
        const ciphertext = Buffer.from(data[1], 'base64');
        const mac = Buffer.from(data[2], 'base64');

        // Verify MAC
        const hmac = crypto.createHmac('sha256', macKey);
        hmac.update(iv);
        hmac.update(ciphertext);
        const calcMac = hmac.digest();
        if (!crypto.timingSafeEqual(mac, calcMac)) {
            console.error("MAC verification failed for a string!");
            return null;
        }

        const decipher = crypto.createDecipheriv('aes-256-cbc', encKey, iv);
        decipher.setAutoPadding(true);
        let decrypted = decipher.update(ciphertext);
        decrypted = Buffer.concat([decrypted, decipher.final()]);
        return decrypted;
    } catch (e) {
        console.error("Exception in decryptType2:", e);
        return null;
    }
}

async function main() {
    const password = await question("Enter Vaultwarden master password: ");
    rl.close();

    console.log("\n--- Initializing ---");

    // 1. Get user info from DB
    const userJson = execSync(`sqlite3 ${DB_PATH} "SELECT email, client_kdf_type, client_kdf_iter, akey, salt FROM users LIMIT 1" -json`).toString();
    const user = JSON.parse(userJson)[0];
    
    const iterations = parseInt(user.client_kdf_iter);
    const akeyStr = user.akey;
    const masterKey = deriveMasterKey(password, user.email, user.client_kdf_type, iterations);
    const { encKey, macKey } = expandKey(masterKey);

    const accountSymmetricKey = decryptType2(akeyStr, encKey, macKey);
    if (!accountSymmetricKey) {
        console.error("Failed to decrypt account symmetric key. Incorrect password?");
        return;
    }
    const userKeyFull = accountSymmetricKey;
    const userEncKey = userKeyFull.slice(0, 32);
    const userMacKey = userKeyFull.slice(32);

    // 2. Load JSON data
    console.log(`Loading JSON from ${JSON_PATH}...`);
    const exportData = JSON.parse(fs.readFileSync(JSON_PATH, 'utf8'));
    const jsonItems = exportData.items || [];
    const jsonMap = {};
    jsonItems.forEach(item => {
        jsonMap[item.name] = {
            creationDate: item.creationDate,
            revisionDate: item.revisionDate
        };
    });

    // 3. Process DB ciphers
    console.log("Reading ciphers from database...");
    const ciphersJson = execSync(`sqlite3 ${DB_PATH} "SELECT uuid, name, created_at, updated_at FROM ciphers" -json`).toString();
    const ciphers = JSON.parse(ciphersJson);

    const dbNameCounts = {};
    const updates = [];

    console.log(`Matching ${ciphers.length} ciphers...`);

    console.log(`First 5 names in JSON map:`, Object.keys(jsonMap).slice(0, 5));

    ciphers.forEach((cipher, index) => {
        let decryptedNameBuffer = decryptType2(cipher.name, userEncKey, userMacKey);
        if (!decryptedNameBuffer) {
            if (index < 5) console.log(`Cipher ${index}: Failed to decrypt name`);
            return;
        }
        let decryptedName = decryptedNameBuffer.toString('utf8');

        if (index < 5) console.log(`Cipher ${index}: Decrypted as "${decryptedName}"`);

        // Uniquify name logic matches uniquify_names.js
        const originalName = decryptedName;
        if (dbNameCounts[originalName] === undefined) {
            dbNameCounts[originalName] = 1;
        } else {
            const count = dbNameCounts[originalName];
            decryptedName = `${originalName} (${count})`;
            dbNameCounts[originalName]++;
        }

        const dates = jsonMap[decryptedName];
        if (dates) {
            updates.push({ 
                uuid: cipher.uuid, 
                creationDate: dates.creationDate, 
                revisionDate: dates.revisionDate, 
                name: decryptedName 
            });
        } else {
            if (index < 5) console.log(`  -> No match in JSON for "${decryptedName}"`);
        }
    });

    console.log(`Found ${updates.length} matches to update.`);

    if (updates.length > 0) {
        const confirm = await new Promise(resolve => {
            const rl2 = readline.createInterface({ input: process.stdin, output: process.stdout });
            rl2.question(`Proceed with updating ${updates.length} records? (y/n): `, ans => {
                rl2.close();
                resolve(ans.toLowerCase() === 'y');
            });
        });

        if (confirm) {
            console.log("Updating database...");
            // Use a temporary SQL file for batch update
            const sqlLines = updates.map(u => {
                const cDate = u.creationDate ? u.creationDate.replace('T', ' ').replace('Z', '') : null;
                const rDate = u.revisionDate ? u.revisionDate.replace('T', ' ').replace('Z', '') : cDate; // Fallback to creation if missing
                
                let setStr = [];
                if (cDate) setStr.push(`created_at = '${cDate}'`);
                if (rDate) setStr.push(`updated_at = '${rDate}'`);
                
                return `UPDATE ciphers SET ${setStr.join(', ')} WHERE uuid = '${u.uuid}';`;
            });
            
            const tempSql = "/Users/gsdstr/hub/0_projects/vaultwarden_creationDate_update/update_dates.sql";
            fs.writeFileSync(tempSql, sqlLines.join('\n'));
            
            try {
                execSync(`sqlite3 ${DB_PATH} < ${tempSql}`);
                console.log("✅ Successfully updated creation dates in database.");
            } catch (err) {
                console.error("Error executing SQL:", err.message);
            } finally {
                fs.unlinkSync(tempSql);
            }
        } else {
            console.log("Aborted.");
        }
    } else {
        console.log("No records found for update.");
    }
}

main().catch(err => console.error(err));
