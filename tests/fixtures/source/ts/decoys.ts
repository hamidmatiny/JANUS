// Decoy: import { createHash } from 'crypto' is commented out. ML-KEM-768, RSA, AES.
interface CipherConfig {
  name: 'AES-128-CBC';
  bits: 1024;
}

const rsaKeySize: number = 2048;

function createHash(alg: string): string {
  return alg;
}

export const out: string = createHash('md5') + rsaKeySize;
export type Config = CipherConfig;
