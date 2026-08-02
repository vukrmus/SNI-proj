import { useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { api } from '../lib/api';
import {
  deriveAuthValue,
  deriveMasterKey,
  decryptPrivateKey,
  encryptPrivateKey,
  generateRsaKeyPair,
  randomHex,
} from '../lib/crypto';
import { setMasterKey, setPrivateKey } from '../lib/keyring';
import type { AuthConfig, User } from '../types';

interface Props {
  config: AuthConfig;
  onAuthed: (user: User) => void;
}

interface PendingMfa {
  ticketId: string;
  mustEnroll?: boolean;
}

interface LoginResponse {
  mfaRequired: boolean;
  mustEnroll?: boolean;
  ticketId?: string;
  user?: User;
}

export default function GuestView({ config, onAuthed }: Props) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [pending, setPending] = useState<PendingMfa | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [qrUrl, setQrUrl] = useState<string | null>(null);

  async function finishLogin(user: User) {
    const key = await deriveMasterKey(password, user.masterSalt!);
    const priv = await decryptPrivateKey(user.encryptedPrivateKey!, key);
    setMasterKey(key);
    setPrivateKey(priv);
    onAuthed(user);
  }

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const pre = await api<{ authSalt: string; masterSalt: string }>(
        `/auth/prelogin?username=${encodeURIComponent(username)}`
      );
      const authValue = await deriveAuthValue(password, pre.authSalt);

      const login = await api<LoginResponse>('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, authValue }),
      });

      if (login.mfaRequired && login.ticketId) {
        setPending({ ticketId: login.ticketId, mustEnroll: login.mustEnroll });
        setMfaCode('');
        if (login.mustEnroll) {
          const enr = await api<{ secret: string; otpauthUrl: string }>('/auth/mfa/enroll', {
            method: 'POST',
            body: JSON.stringify({ ticketId: login.ticketId }),
          });
          setQrUrl(enr.otpauthUrl);
        }
        return;
      }
      if (!login.user) throw new Error('missing user in login response');
      await finishLogin(login.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleTotp(e: React.FormEvent) {
    e.preventDefault();
    if (!pending) return;
    setBusy(true);
    setError(null);
    try {
      let user: User;
      if (pending.mustEnroll) {
        const r = await api<{ user: User }>('/auth/mfa/confirm', {
          method: 'POST',
          body: JSON.stringify({ code: mfaCode, ticketId: pending.ticketId }),
        });
        user = r.user;
      } else {
        const r = await api<{ user: User }>('/auth/mfa', {
          method: 'POST',
          body: JSON.stringify({ code: mfaCode, ticketId: pending.ticketId }),
        });
        user = r.user;
      }
      await finishLogin(user);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (password.length < config.minPasswordLength) {
        throw new Error(`Master password must be at least ${config.minPasswordLength} characters.`);
      }
      if (password !== confirm) {
        throw new Error('Passwords do not match.');
      }

      const masterSalt = randomHex(32);
      const authSalt = randomHex(32);
      const masterKey = await deriveMasterKey(password, masterSalt);
      const authValue = await deriveAuthValue(password, authSalt);
      const { publicPem, privateJwk } = await generateRsaKeyPair();
      const encryptedPrivateKey = await encryptPrivateKey(privateJwk, masterKey);

      const res = await api<{ user: User }>('/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          username,
          authSalt,
          masterSalt,
          authValue,
          publicKey: publicPem,
          encryptedPrivateKey,
        }),
      });

      setMasterKey(masterKey);
      setPrivateKey(await importPrivateKeyForDemo(privateJwk));
      onAuthed(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  if (pending) {
    return (
      <div style={{ maxWidth: 420, margin: '3rem auto', fontFamily: 'sans-serif' }}>
        <h1>Secure Vault</h1>
        <h2>Two-factor authentication</h2>

        {qrUrl && (
          <div style={{ marginBottom: '1rem' }}>
            <p>
              This account requires 2FA. Scan the QR code with your authenticator app to enroll, then enter the 6-digit
              code below.
            </p>
            <QRCodeSVG value={qrUrl} size={180} />
          </div>
        )}

        <form onSubmit={handleTotp}>
          <p>
            <label>
              Authenticator code
              <input
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder="123456"
                inputMode="numeric"
                pattern="\d{6}"
                required
                style={{ width: '100%' }}
              />
            </label>
          </p>
          {error && <p style={{ color: 'red' }}>{error}</p>}
          <button type="submit" disabled={busy}>
            {busy ? 'Verifying…' : 'Verify'}
          </button>
          <button type="button" onClick={() => setPending(null)} disabled={busy} style={{ marginLeft: '0.5rem' }}>
            Back
          </button>
        </form>
      </div>
    );
  }

  return (
    <div style={{ maxWidth: 420, margin: '3rem auto', fontFamily: 'sans-serif' }}>
      <h1>Secure Vault</h1>
      <div style={{ marginBottom: '1rem' }}>
        <button onClick={() => setMode('login')} disabled={mode === 'login'}>
          Login
        </button>{' '}
        <button onClick={() => setMode('register')} disabled={mode === 'register'}>
          Register
        </button>
      </div>

      {mode === 'login' ? (
        <form onSubmit={handleLogin}>
          <p>
            <label>
              Username
              <input value={username} onChange={(e) => setUsername(e.target.value)} required style={{ width: '100%' }} />
            </label>
          </p>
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
          <p>
            <em>The master password is processed locally (PBKDF2) and never sent to the server.</em>
          </p>
          {error && <p style={{ color: 'red' }}>{error}</p>}
          <button type="submit" disabled={busy}>
            {busy ? 'Working…' : 'Login'}
          </button>
        </form>
      ) : (
        <form onSubmit={handleRegister}>
          <p>
            <label>
              Username
              <input value={username} onChange={(e) => setUsername(e.target.value)} required minLength={3} style={{ width: '100%' }} />
            </label>
          </p>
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
          <p>
            <em>
              Minimum {config.minPasswordLength} characters. On registration the browser generates your encryption key
              (PBKDF2) and an RSA key pair locally; the server receives only encrypted material.
            </em>
          </p>
          {error && <p style={{ color: 'red' }}>{error}</p>}
          <button type="submit" disabled={busy}>
            {busy ? 'Working…' : 'Register'}
          </button>
        </form>
      )}

      <hr />
      <p>
        <button type="button" onClick={() => (window.location.href = '/api/auth/oidc/login')}>
          Sign in with Keycloak (OIDC)
        </button>
      </p>
    </div>
  );
}

async function importPrivateKeyForDemo(jwk: JsonWebKey): Promise<CryptoKey> {
  const usages = (jwk.key_ops as KeyUsage[] | undefined) ?? ['decrypt', 'unwrapKey'];
  return crypto.subtle.importKey('jwk', jwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, usages);
}
