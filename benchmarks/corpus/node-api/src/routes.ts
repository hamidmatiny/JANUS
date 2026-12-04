// Route table. No cryptography: identifiers only resemble algorithm names.
export const routes: Record<string, string> = {
  '/rsa-status': 'status',
  '/aes/regions': 'regions',
};

export function hash(path: string): number {
  let h = 0;
  for (const ch of path) h = (h * 33 + ch.charCodeAt(0)) >>> 0;
  return h;
}

export const note = "crypto.createHash('md5') is banned by lint";
