export async function makeSigningKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-521' },
    true,
    ['sign', 'verify'],
  );
}

export async function makeWrapKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['encrypt', 'decrypt'],
  );
}

export async function aesKey(bits: 128 | 256): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: bits }, true, ['encrypt', 'decrypt']);
}

export const sessionKey = (): Promise<CryptoKey> => aesKey(256);

export async function fingerprint(data: ArrayBuffer): Promise<ArrayBuffer> {
  return crypto.subtle.digest('SHA-384', data);
}
