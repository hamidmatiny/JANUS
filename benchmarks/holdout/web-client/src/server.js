import crypto from 'node:crypto';

const { createSign, createDecipheriv, pbkdf2Sync } = crypto;

export function signReport(report, key) {
  const signer = createSign('RSA-SHA1');
  signer.update(report);
  return signer.sign(key, 'base64');
}

export function openLegacy(key, iv, blob) {
  const d = createDecipheriv('des-ede3-cbc', key, iv);
  return Buffer.concat([d.update(blob), d.final()]);
}

export function passwordKey(pw, salt) {
  return pbkdf2Sync(pw, salt, 310000, 32, 'sha512');
}

export function requestId() {
  return crypto.randomBytes(16).toString('hex');
}
