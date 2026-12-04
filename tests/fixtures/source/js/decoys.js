// Decoy: crypto.createHash('md5') appears only in this comment. RSA, AES, SHA1.
const myCrypto = { createHash: (x) => x };
const crypto = myCrypto;

function md5(s) {
  return s.length;
}

const aesCount = 3;
const label = `RSA-2048 with ${aesCount} AES keys`;
console.log(md5('abc'), crypto.createHash('sha1'), label);
