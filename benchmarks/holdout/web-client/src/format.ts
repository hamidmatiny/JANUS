// Display helpers. No cryptography.
export function shortHash(id: string): string {
  return id.slice(0, 7);
}

export const labels = { rsa: 'Regional sales', aes: 'Aesthetics', md5: 'Model 5' };
