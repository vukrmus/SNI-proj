import { webcrypto as crypto } from 'node:crypto';
const subtle = crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

export const ITERATIONS = 210_000;

const toHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const hexToBytes = (hex) => {
  const a = new Uint8Array(hex.length / 2);
  for (let i = 0; i < a.length; i++) a[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return a;
};
const randomHex = (n) => {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return toHex(b);
};
const bytesToBase64 = (bytes) => {
  let s = '';
  bytes.forEach((x) => (s += String.fromCharCode(x)));
  return btoa(s);
};

async function deriveAuthValue(password, saltHex) {
  const m = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    { name: 'PBKDF2', salt: hexToBytes(saltHex), iterations: ITERATIONS, hash: 'SHA-256' },
    m,
    256
  );
  return toHex(bits);
}
async function deriveMasterKey(password, saltHex) {
  const m = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'PBKDF2', salt: hexToBytes(saltHex), iterations: ITERATIONS, hash: 'SHA-256' },
    m,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}
async function genKeyPair() {
  const kp = await subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
  );
  const spki = await subtle.exportKey('spki', kp.publicKey);
  const pem = '-----BEGIN PUBLIC KEY-----\n' + bytesToBase64(new Uint8Array(spki)).match(/.{1,64}/g).join('\n') + '\n-----END PUBLIC KEY-----';
  const jwk = await subtle.exportKey('jwk', kp.privateKey);
  return { pem, jwk };
}
async function encryptBytes(key, data) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, data);
  const c = new Uint8Array(iv.length + ct.byteLength);
  c.set(iv, 0);
  c.set(new Uint8Array(ct), iv.length);
  return bytesToBase64(c);
}
async function decryptBytes(key, b64) {
  const raw = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const iv = raw.slice(0, 12);
  const ct = raw.slice(12);
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return new Uint8Array(pt);
}

export class VaultClient {
  constructor(apiBase) {
    this.apiBase = apiBase;
    this.jar = {};
    this.masterKey = null;
    this.profile = null;
    this.privateJwk = null;
  }

  saveCookies(res) {
    for (const line of res.headers.getSetCookie?.() ?? []) {
      const [pair] = line.split(';');
      const eq = pair.indexOf('=');
      this.jar[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim();
    }
  }
  cookieHeader() {
    return Object.entries(this.jar)
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  async call(path, method = 'GET', body) {
    const res = await fetch(this.apiBase + path, {
      method,
      headers: { 'Content-Type': 'application/json', ...(Object.keys(this.jar).length ? { Cookie: this.cookieHeader() } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    this.saveCookies(res);
    const json = await res.json().catch(() => ({}));
    return { status: res.status, json, headers: res.headers };
  }

  async register(username, password) {
    const masterSalt = randomHex(32);
    const authSalt = randomHex(32);
    const masterKey = await deriveMasterKey(password, masterSalt);
    const authValue = await deriveAuthValue(password, authSalt);
    const { pem, jwk } = await genKeyPair();
    const encryptedPrivateKey = await encryptBytes(masterKey, enc.encode(JSON.stringify(jwk)));
    const r = await this.call('/auth/register', 'POST', {
      username,
      authSalt,
      masterSalt,
      authValue,
      publicKey: pem,
      encryptedPrivateKey,
    });
    if (r.status === 201) {
      this.masterKey = masterKey;
      this.profile = r.json.user;
      this.privateJwk = jwk;
    }
    return r;
  }

  async oidcSetup(password) {
    const masterSalt = randomHex(32);
    const authSalt = randomHex(32);
    const masterKey = await deriveMasterKey(password, masterSalt);
    const authValue = await deriveAuthValue(password, authSalt);
    const { pem, jwk } = await genKeyPair();
    const encryptedPrivateKey = await encryptBytes(masterKey, enc.encode(JSON.stringify(jwk)));
    const r = await this.call('/auth/oidc/setup', 'POST', {
      authSalt,
      masterSalt,
      authValue,
      publicKey: pem,
      encryptedPrivateKey,
    });
    if (r.status === 200) {
      this.masterKey = masterKey;
      this.privateJwk = jwk;
      this.profile = r.json.user;
    }
    return r;
  }

  async login(username, password) {
    const pre = await this.call(`/auth/prelogin?username=${encodeURIComponent(username)}`);
    if (pre.status !== 200) return pre;
    const authValue = await deriveAuthValue(password, pre.json.authSalt);
    const r = await this.call('/auth/login', 'POST', { username, authValue });
    if (r.status === 200 && !r.json.mfaRequired) {
      const masterKey = await deriveMasterKey(password, pre.json.masterSalt);
      this.masterKey = masterKey;
      this.profile = r.json.user;
      const blob = Uint8Array.from(atob(r.json.user.encryptedPrivateKey), (c) => c.charCodeAt(0));
      const iv = blob.slice(0, 12);
      const ct = blob.slice(12);
      const pt = await subtle.decrypt({ name: 'AES-GCM', iv }, masterKey, ct);
      this.privateJwk = JSON.parse(dec.decode(pt));
    }
    return r;
  }

  async encryptSecret(name, value) {
    const encName = await encryptBytes(this.masterKey, enc.encode(name));
    const encBlob = await encryptBytes(this.masterKey, enc.encode(JSON.stringify({ name, value })));
    return { name: encName, encryptedBlob: encBlob };
  }
  async decryptSecretName(b64) {
    return dec.decode(await decryptBytes(this.masterKey, b64));
  }
  async decryptSecretBlob(b64) {
    return JSON.parse(dec.decode(await decryptBytes(this.masterKey, b64)));
  }
  createSecret(name, value) {
    return this.encryptSecret(name, value).then((p) =>
      this.call('/secrets', 'POST', { name: p.name, encryptedBlob: p.encryptedBlob })
    );
  }
  listSecrets() {
    return this.call('/secrets');
  }
  getSecret(id) {
    return this.call(`/secrets/${id}`);
  }
  updateSecret(id, name, value) {
    return this.encryptSecret(name, value).then((p) =>
      this.call(`/secrets/${id}`, 'PUT', { name: p.name, encryptedBlob: p.encryptedBlob })
    );
  }
  deleteSecret(id) {
    return this.call(`/secrets/${id}`, 'DELETE');
  }

  refresh() {
    return this.call('/auth/refresh', 'POST');
  }

  searchUsers(q) {
    return this.call(`/users/search?q=${encodeURIComponent(q)}`);
  }
  getPublicKey(userId) {
    return this.call(`/users/${userId}/public-key`);
  }
  async encryptForShare(userId, name, value) {
    const pk = await this.getPublicKey(userId);
    const spki = Uint8Array.from(
      atob(pk.json.publicKey.replace('-----BEGIN PUBLIC KEY-----', '').replace('-----END PUBLIC KEY-----', '').replace(/\s/g, '')),
      (c) => c.charCodeAt(0)
    );
    const pub = await subtle.importKey('spki', spki, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt', 'wrapKey']);
    const aes = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, aes, enc.encode(JSON.stringify({ name, value })));
    const wrapped = await subtle.wrapKey('raw', aes, pub, { name: 'RSA-OAEP' });
    return JSON.stringify({
      iv: bytesToBase64(iv),
      wrappedKey: bytesToBase64(new Uint8Array(wrapped)),
      ciphertext: bytesToBase64(new Uint8Array(ct)),
    });
  }
  shareSecret(secretId, userId, name, value) {
    return this.encryptForShare(userId, name, value).then((blob) =>
      this.call(`/secrets/${secretId}/shares`, 'POST', { userId, encryptedBlob: blob })
    );
  }
  listShares(secretId) {
    return this.call(`/secrets/${secretId}/shares`);
  }
  revokeShare(secretId, userId) {
    return this.call(`/secrets/${secretId}/shares/${userId}`, 'DELETE');
  }
  sharedWithMe() {
    return this.call('/secrets/shared');
  }
  async decryptShare(blob) {
    const o = JSON.parse(blob);
    const usages = this.privateJwk.key_ops ?? ['decrypt', 'unwrapKey'];
    const priv = await subtle.importKey(
      'jwk',
      this.privateJwk,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      true,
      usages
    );
    const aes = await subtle.unwrapKey(
      'raw',
      Uint8Array.from(atob(o.wrappedKey), (c) => c.charCodeAt(0)),
      priv,
      { name: 'RSA-OAEP' },
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
    const pt = await subtle.decrypt(
      { name: 'AES-GCM', iv: Uint8Array.from(atob(o.iv), (c) => c.charCodeAt(0)) },
      aes,
      Uint8Array.from(atob(o.ciphertext), (c) => c.charCodeAt(0))
    );
    return JSON.parse(dec.decode(pt));
  }
}
