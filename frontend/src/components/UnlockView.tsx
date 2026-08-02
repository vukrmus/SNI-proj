import { useState } from 'react';
import { deriveMasterKey, decryptPrivateKey } from '../lib/crypto';
import { setMasterKey, setPrivateKey } from '../lib/keyring';
import type { User } from '../types';

interface Props {
  user: User;
  onUnlocked: () => void;
  onLogout: () => void;
}

export default function UnlockView({ user, onUnlocked, onLogout }: Props) {
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleUnlock(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const key = await deriveMasterKey(password, user.masterSalt!);
      const priv = await decryptPrivateKey(user.encryptedPrivateKey!, key);
      setMasterKey(key);
      setPrivateKey(priv);
      onUnlocked();
    } catch {
      setError('Wrong master password.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={{ maxWidth: 420, margin: '3rem auto', fontFamily: 'sans-serif' }}>
      <h1>Secure Vault</h1>
      <p>
        Signed in as <strong>{user.username}</strong> ({user.role}). Enter your master password to unlock.
      </p>
      <form onSubmit={handleUnlock}>
        <p>
          <label>
            Master password
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              style={{ width: '100%' }}
            />
          </label>
        </p>
        {error && <p style={{ color: 'red' }}>{error}</p>}
        <button type="submit" disabled={busy}>
          {busy ? 'Unlocking…' : 'Unlock'}
        </button>
      </form>
      <button onClick={onLogout} style={{ marginTop: '1rem' }}>
        Log out
      </button>
    </div>
  );
}
