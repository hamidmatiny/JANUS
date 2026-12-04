// Fixture: planted crypto usage in TypeScript.
import * as nodeCrypto from 'crypto';
import { createHmac as hmac } from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem';

export function run(data: string): string {
  const h: string = nodeCrypto.createHash('sha512').update(data).digest('hex'); // expect: sha512
  const mac = hmac('sha1', 'key'); // expect: sha1
  const keys = ml_kem768.keygen(); // expect: ml-kem
  const pair = nodeCrypto.generateKeyPairSync('ed25519'); // expect: eddsa
  return h + mac.digest('hex') + String(keys) + String(pair);
}
