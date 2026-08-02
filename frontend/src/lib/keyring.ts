let masterKey: CryptoKey | null = null;
let privateKey: CryptoKey | null = null;

export function setMasterKey(key: CryptoKey): void {
  masterKey = key;
}

export function getMasterKey(): CryptoKey | null {
  return masterKey;
}

export function setPrivateKey(key: CryptoKey): void {
  privateKey = key;
}

export function getPrivateKey(): CryptoKey | null {
  return privateKey;
}

export function clearKeys(): void {
  masterKey = null;
  privateKey = null;
}
