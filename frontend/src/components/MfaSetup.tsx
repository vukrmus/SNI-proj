import { useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { api } from '../lib/api';

interface Props {
  enabled: boolean;
  onChanged: (enabled: boolean) => void;
}

export default function MfaSetup({ enabled, onChanged }: Props) {
  const [mode, setMode] = useState<'idle' | 'enroll' | 'disable'>('idle');
  const [qrUrl, setQrUrl] = useState<string | null>(null);
  const [secret, setSecret] = useState('');
  const [code, setCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function startEnroll() {
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ secret: string; otpauthUrl: string }>('/auth/mfa/enroll', {
        method: 'POST',
        body: JSON.stringify({}),
      });
      setSecret(r.secret);
      setQrUrl(r.otpauthUrl);
      setCode('');
      setMode('enroll');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function confirmEnroll(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api('/auth/mfa/confirm', { method: 'POST', body: JSON.stringify({ code }) });
      setMode('idle');
      setQrUrl(null);
      setCode('');
      onChanged(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDisable(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api('/auth/mfa/disable', { method: 'POST', body: JSON.stringify({ code }) });
      setMode('idle');
      setCode('');
      onChanged(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section style={{ border: '1px solid #ccc', padding: '1rem', marginTop: '2rem' }}>
      <h3>Two-factor authentication (TOTP)</h3>
      <p>
        Status: <strong>{enabled ? 'Enabled' : 'Disabled'}</strong>
      </p>

      {error && <p style={{ color: 'red' }}>Error: {error}</p>}

      {mode === 'idle' && !enabled && (
        <button onClick={startEnroll} disabled={busy}>
          Enable 2FA
        </button>
      )}

      {mode === 'enroll' && qrUrl && (
        <div>
          <p>Scan this QR code with your authenticator app, then enter the 6-digit code to confirm.</p>
          <QRCodeSVG value={qrUrl} size={180} />
          <p>
            <small>
              Manual entry secret: <code>{secret}</code>
            </small>
          </p>
          <form onSubmit={confirmEnroll}>
            <input
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="123456"
              inputMode="numeric"
              pattern="\d{6}"
              required
            />
            <button type="submit" disabled={busy}>
              {busy ? 'Verifying…' : 'Confirm'}
            </button>
          </form>
        </div>
      )}

      {enabled && (
        <>
          {mode === 'disable' ? (
            <form onSubmit={handleDisable}>
              <p>Enter a current code from your authenticator to disable 2FA.</p>
              <input
                value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder="123456"
                inputMode="numeric"
                pattern="\d{6}"
                required
              />
              <button type="submit" disabled={busy}>
                {busy ? 'Disabling…' : 'Disable 2FA'}
              </button>{' '}
              <button type="button" onClick={() => setMode('idle')} disabled={busy}>
                Cancel
              </button>
            </form>
          ) : (
            <button onClick={() => setMode('disable')}>Disable 2FA</button>
          )}
        </>
      )}
    </section>
  );
}
