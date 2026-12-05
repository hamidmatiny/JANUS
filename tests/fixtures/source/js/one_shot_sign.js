// Fixture: Node one-shot sign/verify and scrypt. Each expected finding carries an `expect:` marker.
const crypto = require('crypto');

function run(data, key, pub, sig) {
  const s = crypto.sign('sha384', data, key); // expect: sha384
  const ok = crypto.verify('sha256', data, pub, sig); // expect: sha256
  return [s, ok];
}

module.exports = { run };
