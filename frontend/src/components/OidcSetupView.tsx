import { useState } from 'react';
import { api } from '../lib/api';
import {
  deriveAuthValue,
  deriveMasterKey,
  encryptPrivateKey,
  generateRsaKeyPair,
  importPrivateKey,
  randomHex,
} from '../lib/crypto';
import { setMasterKey, setPrivateKey } from '../lib/keyring';
import type { AuthConfig, User } from '../types';

interface Props {
  user: User;
  config: AuthConfig;
  onDone: (user: User) => void;
  onLogout: () => void;
}

export default function OidcSetupView({ user, config, onDone, onLogout }: Props) {
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (password.length < config.minPasswordLength) {
      setError(`Master password must be at least ${config.minPasswordLength} characters.`);
      return;
    }
    if (password !== confirm) {
      setError('Passwords do not match.');
      return;
    }

    setBusy(true);
    try {
      const masterSalt = randomHex(32);
      const authSalt = randomHex(32);
      const masterKey = await deriveMasterKey(password, masterSalt);
      const authValue = await deriveAuthValue(password, authSalt);
      const { publicPem, privateJwk } = await generateRsaKeyPair();
      const encryptedPrivateKey = await encryptPrivateKey(privateJwk, masterKey);

      const res = await api<{ user: User }>('/auth/oidc/setup', {
        method: 'POST',
        body: JSON.stringify({ authSalt, masterSalt, authValue, publicKey: publicPem, encryptedPrivateKey }),
      });

      setMasterKey(masterKey);
      setPrivateKey(await importPrivateKey(privateJwk));
      onDone(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={{ maxWidth: 420, margin: '3rem auto', fontFamily: 'sans-serif' }}>
      <h1>Secure Vault</h1>
      <p>
        Signed in as <strong>{user.username}</strong> via Keycloak (OIDC){user.role === 'admin' ? ' · Admin' : ''}.
      </p>
      <p>
        To encrypt your secrets you need a <strong>master password</strong>. It is processed locally (PBKDF2) and never
        sent to the server.
      </p>
      <form onSubmit={handleSubmit}>
        <p>
          <label>
            Master password
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              minLength={config.minPasswordLength}
              style={{ width: '100%' }}
            />
          </label>
        </p>
        <p>
          <label>
            Confirm password
            <input
              type="password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              required
              style={{ width: '100%' }}
            />
          </label>
        </p>
        {error && <p style={{ color: 'red' }}>{error}</p>}
        <button type="submit" disabled={busy}>
          {busy ? 'Setting up…' : 'Set master password'}
        </button>{' '}
        <button type="button" onClick={onLogout} disabled={busy}>
          Log out
        </button>
      </form>
    </div>
  );
}
