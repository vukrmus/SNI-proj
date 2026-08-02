const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const PBKDF2_ITERATIONS = 210_000;

export function randomHex(bytes: number): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const buf = new ArrayBuffer(hex.length / 2);
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function bufferToHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64);
  const buf = new ArrayBuffer(bin.length);
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function importPbkdf2(password: string, usages: KeyUsage[]): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, usages);
}

export async function deriveMasterKey(password: string, saltHex: string): Promise<CryptoKey> {
  const material = await importPbkdf2(password, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: hexToBytes(saltHex), iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function deriveAuthValue(password: string, saltHex: string): Promise<string> {
  const material = await importPbkdf2(password, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: hexToBytes(saltHex), iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    material,
    256
  );
  return bufferToHex(bits);
}

export interface KeyPair {
  publicPem: string;
  privateJwk: JsonWebKey;
}

export async function generateRsaKeyPair(): Promise<KeyPair> {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
  );
  const spki = await crypto.subtle.exportKey('spki', pair.publicKey);
  const b64 = bytesToBase64(new Uint8Array(spki));
  const body = b64.match(/.{1,64}/g)!.join('\n');
  const publicPem = `-----BEGIN PUBLIC KEY-----\n${body}\n-----END PUBLIC KEY-----`;
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  return { publicPem, privateJwk };
}

export async function encryptBytes(key: CryptoKey, data: Uint8Array): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plain = new Uint8Array(data.byteLength);
  plain.set(data);
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain);
  const combined = new Uint8Array(iv.length + ciphertext.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(ciphertext), iv.length);
  return bytesToBase64(combined);
}

export async function decryptBytes(key: CryptoKey, blobB64: string): Promise<Uint8Array> {
  const data = base64ToBytes(blobB64);
  const iv = new Uint8Array(data.buffer, data.byteOffset, 12);
  const ciphertext = new Uint8Array(data.buffer, data.byteOffset + 12, data.byteLength - 12);
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  return new Uint8Array(plaintext);
}

export async function encryptString(key: CryptoKey, plain: string): Promise<string> {
  return encryptBytes(key, encoder.encode(plain));
}

export async function decryptString(key: CryptoKey, blobB64: string): Promise<string> {
  return decoder.decode(await decryptBytes(key, blobB64));
}

export async function encryptJson(key: CryptoKey, obj: unknown): Promise<string> {
  return encryptBytes(key, encoder.encode(JSON.stringify(obj)));
}

export async function decryptJson<T>(key: CryptoKey, blobB64: string): Promise<T> {
  return JSON.parse(decoder.decode(await decryptBytes(key, blobB64))) as T;
}

export async function encryptPrivateKey(privateJwk: JsonWebKey, masterKey: CryptoKey): Promise<string> {
  return encryptBytes(masterKey, encoder.encode(JSON.stringify(privateJwk)));
}

export async function importPrivateKey(jwk: JsonWebKey): Promise<CryptoKey> {
  const usages = (jwk.key_ops as KeyUsage[] | undefined) ?? ['decrypt', 'unwrapKey'];
  return crypto.subtle.importKey('jwk', jwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, usages);
}

export async function decryptPrivateKey(blobB64: string, masterKey: CryptoKey): Promise<CryptoKey> {
  const plaintext = await decryptBytes(masterKey, blobB64);
  const jwk = JSON.parse(decoder.decode(plaintext)) as JsonWebKey;
  const usages = (jwk.key_ops as KeyUsage[] | undefined) ?? ['decrypt', 'unwrapKey'];
  return crypto.subtle.importKey('jwk', jwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, usages);
}

export async function importPublicKeyPem(pem: string): Promise<CryptoKey> {
  const b64 = pem
    .replace('-----BEGIN PUBLIC KEY-----', '')
    .replace('-----END PUBLIC KEY-----', '')
    .replace(/\s/g, '');
  return crypto.subtle.importKey('spki', base64ToBytes(b64), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt', 'wrapKey']);
}

export async function encryptSharedSecret(publicKey: CryptoKey, payload: Uint8Array): Promise<string> {
  const aesKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plain = new Uint8Array(payload.byteLength);
  plain.set(payload);
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plain);
  const wrappedKey = await crypto.subtle.wrapKey('raw', aesKey, publicKey, { name: 'RSA-OAEP' });
  return JSON.stringify({
    iv: bytesToBase64(iv),
    wrappedKey: bytesToBase64(new Uint8Array(wrappedKey)),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  });
}

export async function decryptSharedSecret(privateKey: CryptoKey, blob: string): Promise<Uint8Array> {
  const { iv, wrappedKey, ciphertext } = JSON.parse(blob) as {
    iv: string;
    wrappedKey: string;
    ciphertext: string;
  };
  const aesKey = await crypto.subtle.unwrapKey(
    'raw',
    base64ToBytes(wrappedKey),
    privateKey,
    { name: 'RSA-OAEP' },
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: base64ToBytes(iv) }, aesKey, base64ToBytes(ciphertext));
  return new Uint8Array(plaintext);
}

export async function decryptWithRsa(privateKey: CryptoKey, ciphertextB64: string): Promise<Uint8Array> {
  const ct = base64ToBytes(ciphertextB64);
  const pt = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, ct);
  return new Uint8Array(pt);
}
