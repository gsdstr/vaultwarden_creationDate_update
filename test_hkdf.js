const crypto = require('crypto');

function hkdfExpand(prk, info, length) {
    const infoBuf = Buffer.from(info, 'utf8');
    const hmac = crypto.createHmac('sha256', prk);
    hmac.update(infoBuf);
    hmac.update(Buffer.from([1]));
    return hmac.digest().slice(0, length);
}

const prk = Buffer.alloc(32, 1);
const info = 'enc';

const expanded1 = hkdfExpand(prk, info, 32);
const expanded2 = crypto.hkdfSync('sha256', prk, Buffer.alloc(0), info, 32);

console.log("My Expand:  ", expanded1.toString('hex'));
console.log("Node HKDF:  ", expanded2.toString('hex'));
