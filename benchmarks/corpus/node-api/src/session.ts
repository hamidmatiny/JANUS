import * as nodeCrypto from 'node:crypto';
import { scryptSync, createHmac } from 'node:crypto';

export function deriveKey(password: string, salt: Buffer): Buffer {
  return scryptSync(password, salt, 32);
}

export function sign(body: string, key: Buffer): string {
  return createHmac('sha384', key).update(body).digest('base64');
}

export function exchange(): Buffer {
  const ecdh = nodeCrypto.createECDH('secp384r1');
  return ecdh.generateKeys();
}

export function weakDigest(s: string): string {
  return nodeCrypto.createHash('md5').update(s).digest('hex');
}
