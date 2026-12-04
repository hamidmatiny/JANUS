// Fixture: planted crypto usage. Each expected finding carries an `expect:` marker.
const crypto = require('node:crypto');
const { createHash } = require('crypto');
const forge = require('node-forge');

const BITS = 2048;

function run(data) {
  const md5 = crypto.createHash('md5').update(data).digest('hex'); // expect: md5
  const sha = createHash('sha256'); // expect: sha256
  const iv = crypto.randomBytes(16);
  const c = crypto.createCipheriv('aes-128-cbc', crypto.randomBytes(16), iv); // expect: aes:128
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: BITS }); // expect: rsa:2048
  const ecdh = crypto.createECDH('prime256v1'); // expect: ecdh:256
  const sign = crypto.createSign('RSA-SHA1'); // expect: rsa, sha1
  const kp = forge.pki.rsa.generateKeyPair({ bits: 1024 }); // expect: rsa:1024
  return [md5, sha, c, publicKey, ecdh, sign, kp];
}

async function web() {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']); // expect: aes:256
}

module.exports = { run, web };
