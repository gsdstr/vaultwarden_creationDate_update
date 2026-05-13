const fs = require('fs');
const path = require('path');

const FILE_PATH = "/Users/gsdstr/hub/0_projects/vaultwarden_creationDate_update/bitwarden_export.json";

function main() {
    if (!fs.existsSync(FILE_PATH)) {
        console.error(`File not found: ${FILE_PATH}`);
        return;
    }

    const data = JSON.parse(fs.readFileSync(FILE_PATH, 'utf8'));
    const items = data.items || [];
    
    const nameCounts = {};
    let changesCount = 0;

    console.log(`Processing ${items.length} items...`);

    items.forEach(item => {
        const originalName = item.name || "Unnamed";
        
        if (nameCounts[originalName] === undefined) {
            nameCounts[originalName] = 1;
        } else {
            const count = nameCounts[originalName];
            const newName = `${originalName} (${count})`;
            console.log(`Renaming: "${originalName}" -> "${newName}"`);
            item.name = newName;
            nameCounts[originalName]++;
            changesCount++;
        }
    });

    if (changesCount > 0) {
        fs.writeFileSync(FILE_PATH, JSON.stringify(data, null, 2), 'utf8');
        console.log(`\n✅ Done! Updated ${changesCount} duplicate names in ${FILE_PATH}`);
    } else {
        console.log("\nNo duplicate names found. No changes made.");
    }
}

main();
