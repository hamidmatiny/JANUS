'use strict';
const { createCipheriv: enc, createHash, randomBytes, generateKeyPairSync } = require('crypto');
const jwt = require('jsonwebtoken');

const DATA_KEY = randomBytes(32);

function encryptRecord(plaintext) {
  const iv = randomBytes(12);
  const cipher = enc('aes-256-gcm', DATA_KEY, iv);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

function legacyEncrypt(key, iv, data) {
  const c = enc('aes-128-cbc', key, iv);
  return Buffer.concat([c.update(data), c.final()]);
}

function hashWith(alg, data) {
  return createHash(alg).update(data).digest('hex');
}

function fileId(buf) {
  return hashWith('sha1', buf);
}

function issueToken(claims, privateKey) {
  return jwt.sign(claims, privateKey, { algorithm: 'RS256', expiresIn: '1h' });
}

function serviceKeys() {
  return generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
}

module.exports = { encryptRecord, legacyEncrypt, fileId, issueToken, serviceKeys };
