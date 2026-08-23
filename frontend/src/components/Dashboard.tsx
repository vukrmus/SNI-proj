import { useCallback, useEffect, useState } from 'react';
import { api } from '../lib/api';
import {
  decryptJson,
  decryptSharedSecret,
  decryptString,
  encryptJson,
  encryptSharedSecret,
  encryptString,
  importPublicKeyPem,
} from '../lib/crypto';
import { getMasterKey, getPrivateKey } from '../lib/keyring';
import type { Secret, SecretSummary, ShareRecipient, SharedSecret, User } from '../types';
import AdminPanel from './AdminPanel';
import MfaSetup from './MfaSetup';

interface Item extends SecretSummary {
  plainName: string;
}

interface SharedItem extends SharedSecret {
  plainName: string;
}

const decoder = new TextDecoder();

interface Props {
  user: User;
  onLogout: () => void;
}

export default function Dashboard({ user, onLogout }: Props) {
  const masterKey = getMasterKey();
  const privateKey = getPrivateKey();

  const [items, setItems] = useState<Item[]>([]);
  const [sharedItems, setSharedItems] = useState<SharedItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [mfaEnabled, setMfaEnabled] = useState<boolean>(user.totp_enabled);

  const [view, setView] = useState<'list' | 'new'>('list');

  const [selected, setSelected] = useState<Item | null>(null);
  const [plain, setPlain] = useState<{ name: string; value: string } | null>(null);
  const [locked, setLocked] = useState<{ id: string; name: string } | null>(null);

  const [sharedSelected, setSharedSelected] = useState<SharedItem | null>(null);
  const [sharedPlain, setSharedPlain] = useState<{ name: string; value: string } | null>(null);

  const [shareOpen, setShareOpen] = useState(false);
  const [shareQuery, setShareQuery] = useState('');
  const [shareResults, setShareResults] = useState<{ id: string; username: string }[]>([]);
  const [shares, setShares] = useState<ShareRecipient[]>([]);

  const [name, setName] = useState('');
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    if (!masterKey || !privateKey) return;
    setLoading(true);
    setError(null);
    try {
      const [own, sharedRes] = await Promise.all([
        api<{ secrets: SecretSummary[] }>('/secrets'),
        api<{ shares: SharedSecret[] }>('/secrets/shared'),
      ]);

      const decrypted: Item[] = [];
      for (const s of own.secrets) {
        let plainName = '(unreadable)';
        try {
          plainName = await decryptString(masterKey, s.name);
        } catch {
          void 0;
        }
        decrypted.push({ ...s, plainName });
      }

      const sharedDecrypted: SharedItem[] = [];
      for (const s of sharedRes.shares) {
        let plainName = '(unreadable)';
        try {
          const bytes = await decryptSharedSecret(privateKey, s.encryptedBlob);
          plainName = (JSON.parse(decoder.decode(bytes)) as { name: string }).name;
        } catch {
          void 0;
        }
        sharedDecrypted.push({ ...s, plainName });
      }

      setItems(decrypted);
      setSharedItems(sharedDecrypted);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [masterKey, privateKey]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  async function openSecret(item: Item) {
    if (!masterKey) return;
    setError(null);
    setBusy(true);
    try {
      const res = await api<{ secret: Secret }>(`/secrets/${item.id}`);
      const p = await decryptJson<{ name: string; value: string }>(masterKey, res.secret.encryptedBlob);
      setSelected(item);
      setPlain(p);
      setName(p.name);
      setValue(p.value);
      setShareOpen(false);
      await loadShares(item.id);
    } catch (err) {
      const e = err as Error & { status?: number };
      if (e.status === 423) {
        setLocked({ id: item.id, name: item.plainName });
        setName(item.plainName);
        setValue('');
        return;
      }
      setError(e.message ?? String(err));
    } finally {
      setBusy(false);
    }
  }

  async function loadShares(secretId: string) {
    try {
      const res = await api<{ shares: ShareRecipient[] }>(`/secrets/${secretId}/shares`);
      setShares(res.shares);
    } catch {
      setShares([]);
    }
  }

  async function openShared(item: SharedItem) {
    if (!privateKey) return;
    setError(null);
    setBusy(true);
    try {
      const res = await api<{ share: SharedSecret }>(`/secrets/shared/${item.secretId}`);
      const bytes = await decryptSharedSecret(privateKey, res.share.encryptedBlob);
      const p = JSON.parse(decoder.decode(bytes)) as { name: string; value: string };
      setSharedSelected(item);
      setSharedPlain(p);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function searchUsers(q: string) {
    setShareQuery(q);
    if (q.trim().length < 2) {
      setShareResults([]);
      return;
    }
    try {
      const res = await api<{ users: { id: string; username: string }[] }>(`/users/search?q=${encodeURIComponent(q)}`);
      setShareResults(res.users);
    } catch {
      setShareResults([]);
    }
  }

  async function doShare(recipient: { id: string; username: string }) {
    if (!masterKey || !selected || !plain) return;
    setBusy(true);
    setError(null);
    try {
      const pk = await api<{ publicKey: string }>(`/users/${recipient.id}/public-key`);
      const publicKey = await importPublicKeyPem(pk.publicKey);
      const payload = new TextEncoder().encode(JSON.stringify({ name: plain.name, value: plain.value }));
      const encryptedBlob = await encryptSharedSecret(publicKey, payload);
      await api(`/secrets/${selected.id}/shares`, {
        method: 'POST',
        body: JSON.stringify({ userId: recipient.id, encryptedBlob }),
      });
      setShareQuery('');
      setShareResults([]);
      await loadShares(selected.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function revokeShare(userId: string) {
    if (!selected) return;
    setBusy(true);
    setError(null);
    try {
      await api(`/secrets/${selected.id}/shares/${userId}`, { method: 'DELETE' });
      await loadShares(selected.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!masterKey) return;
    setBusy(true);
    setError(null);
    try {
      const [encName, encBlob] = await Promise.all([
        encryptString(masterKey, name),
        encryptJson(masterKey, { name, value }),
      ]);
      await api<{ secret: Secret }>('/secrets', {
        method: 'POST',
        body: JSON.stringify({ name: encName, encryptedBlob: encBlob }),
      });
      setName('');
      setValue('');
      setView('list');
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    if (!masterKey || !selected) return;
    setBusy(true);
    setError(null);
    try {
      const [encName, encBlob] = await Promise.all([
        encryptString(masterKey, name),
        encryptJson(masterKey, { name, value }),
      ]);
      await api<{ secret: Secret }>(`/secrets/${selected.id}`, {
        method: 'PUT',
        body: JSON.stringify({ name: encName, encryptedBlob: encBlob }),
      });
      setSelected(null);
      setPlain(null);
      setShareOpen(false);
      setView('list');
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRotate() {
    if (!masterKey || !selected) return;
    setBusy(true);
    setError(null);
    try {
      const [encName, encBlob] = await Promise.all([
        encryptString(masterKey, name),
        encryptJson(masterKey, { name, value }),
      ]);
      await api<{ secret: Secret }>(`/secrets/${selected.id}`, {
        method: 'PUT',
        body: JSON.stringify({ name: encName, encryptedBlob: encBlob }),
      });
      setSelected(null);
      setPlain(null);
      setShareOpen(false);
      setView('list');
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRotateLocked(e: React.FormEvent) {
    e.preventDefault();
    if (!masterKey || !locked) return;
    setBusy(true);
    setError(null);
    try {
      const [encName, encBlob] = await Promise.all([
        encryptString(masterKey, name),
        encryptJson(masterKey, { name, value }),
      ]);
      await api<{ secret: Secret }>(`/secrets/${locked.id}`, {
        method: 'PUT',
        body: JSON.stringify({ name: encName, encryptedBlob: encBlob }),
      });
      setLocked(null);
      setName('');
      setValue('');
      setView('list');
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete() {
    if (!masterKey || !selected) return;
    if (!window.confirm(`Delete "${plain?.name}"? This cannot be undone.`)) return;
    setBusy(true);
    setError(null);
    try {
      await api(`/secrets/${selected.id}`, { method: 'DELETE' });
      setSelected(null);
      setPlain(null);
      setView('list');
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={{ maxWidth: 760, margin: '2rem auto', fontFamily: 'sans-serif' }}>
      <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <h1>Secure Vault</h1>
        <span>
          {user.username} ({user.role}) <button onClick={onLogout}>Log out</button>
        </span>
      </header>

      {error && <p style={{ color: 'red' }}>Error: {error}</p>}

      {view === 'list' && !selected && !sharedSelected && !locked && (
        <>
          <p style={{ display: 'flex', gap: '0.5rem' }}>
            <button onClick={() => setView('new')}>New secret</button>
            <button onClick={() => void refresh()}>Refresh</button>
          </p>

          <h2>My secrets</h2>
          {loading && <p>Loading…</p>}
          {!loading && items.length === 0 && <p>No secrets yet.</p>}
          <ul style={{ listStyle: 'none', padding: 0 }}>
            {items.map((item) => (
              <li key={item.id} style={{ marginBottom: '0.5rem' }}>
                <button
                  onClick={() => void openSecret(item)}
                  style={{ textAlign: 'left', width: '100%', display: 'flex', justifyContent: 'space-between' }}
                >
                  <span>{item.plainName}</span>
                  <span>
                    {item.rotationDue && <strong style={{ color: 'darkorange' }}>rotation due </strong>}
                    <small>{item.updatedAt.slice(0, 16).replace('T', ' ')}</small>
                  </span>
                </button>
              </li>
            ))}
          </ul>

          <h2>Shared with me</h2>
          {!loading && sharedItems.length === 0 && <p>Nothing shared with you yet.</p>}
          <ul style={{ listStyle: 'none', padding: 0 }}>
            {sharedItems.map((item) => (
              <li key={item.id} style={{ marginBottom: '0.5rem' }}>
                <button onClick={() => void openShared(item)} style={{ textAlign: 'left', width: '100%' }}>
                  <span>
                    {item.plainName} <small>(from {item.ownerUsername})</small>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </>
      )}

      {view === 'new' && (
        <form onSubmit={handleCreate}>
          <h2>New secret</h2>
          <p>
            <label>
              Name
              <input value={name} onChange={(e) => setName(e.target.value)} required style={{ width: '100%' }} />
            </label>
          </p>
          <p>
            <label>
              Value
              <textarea value={value} onChange={(e) => setValue(e.target.value)} required style={{ width: '100%', minHeight: 80 }} />
            </label>
          </p>
          <p>
            <em>Encrypted in your browser with AES-GCM before it reaches the server.</em>
          </p>
          <button type="submit" disabled={busy}>
            {busy ? 'Saving…' : 'Create'}
          </button>{' '}
          <button type="button" onClick={() => setView('list')} disabled={busy}>
            Cancel
          </button>
        </form>
      )}

      {locked && (
        <form onSubmit={handleRotateLocked}>
          <h2>Secret locked: {locked.name}</h2>
          <p style={{ color: 'darkorange' }}>
            <strong>Rotation is overdue.</strong> The stored value cannot be read until you rotate it. Enter a new
            value below; it will be re-encrypted and the rotation deadline reset.
          </p>
          <p>
            <label>
              Name
              <input value={name} onChange={(e) => setName(e.target.value)} required style={{ width: '100%' }} />
            </label>
          </p>
          <p>
            <label>
              New value
              <textarea value={value} onChange={(e) => setValue(e.target.value)} required style={{ width: '100%', minHeight: 80 }} />
            </label>
          </p>
          <button type="submit" disabled={busy}>
            {busy ? 'Rotating…' : 'Rotate now'}
          </button>{' '}
          <button type="button" onClick={() => setLocked(null)} disabled={busy}>
            Cancel
          </button>
        </form>
      )}

      {selected && plain && (
        <form onSubmit={handleSave}>
          <h2>Secret: {plain.name}</h2>
          <p>
            <label>
              Name
              <input value={name} onChange={(e) => setName(e.target.value)} required style={{ width: '100%' }} />
            </label>
          </p>
          <p>
            <label>
              Value
              <textarea value={value} onChange={(e) => setValue(e.target.value)} required style={{ width: '100%', minHeight: 80 }} />
            </label>
          </p>
          <p>
            <button type="submit" disabled={busy}>
              {busy ? 'Saving…' : 'Save'}
            </button>{' '}
            <button type="button" onClick={() => void handleRotate()} disabled={busy}>
              Rotate (re-encrypt)
            </button>{' '}
            <button type="button" onClick={() => void handleDelete()} disabled={busy} style={{ color: 'red' }}>
              Delete
            </button>{' '}
            <button type="button" onClick={() => setSelected(null)} disabled={busy}>
              Back
            </button>
          </p>

          <hr />

          <p>
            <strong>Sharing</strong>{' '}
            <button type="button" onClick={() => setShareOpen((o) => !o)}>
              {shareOpen ? 'Close' : 'Share'}
            </button>
          </p>

          {shareOpen && (
            <div>
              <p>
                <input
                  type="search"
                  placeholder="Search username…"
                  value={shareQuery}
                  onChange={(e) => void searchUsers(e.target.value)}
                  style={{ width: '100%' }}
                />
              </p>
              <ul style={{ listStyle: 'none', padding: 0 }}>
                {shareResults.map((u) => (
                  <li key={u.id} style={{ marginBottom: '0.25rem' }}>
                    <button type="button" onClick={() => void doShare(u)} disabled={busy}>
                      Share with {u.username}
                    </button>
                  </li>
                ))}
              </ul>
              <p>
                <em>
                  The secret is re-encrypted locally with {`{name,value}`} under a fresh AES key, and that key is
                  wrapped with the recipient's RSA public key. The server stores the blob without seeing anything.
                </em>
              </p>
              {shares.length > 0 && (
                <ul style={{ listStyle: 'none', padding: 0 }}>
                  {shares.map((s) => (
                    <li key={s.userId} style={{ marginBottom: '0.25rem' }}>
                      {s.username}{' '}
                      <button type="button" onClick={() => void revokeShare(s.userId)} disabled={busy}>
                        Revoke
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </form>
      )}

      {sharedSelected && sharedPlain && (
        <div>
          <h2>Shared secret: {sharedPlain.name}</h2>
          <p>
            <strong>Shared by:</strong> {sharedSelected.ownerUsername}
          </p>
          <p>
            <label>
              Value
              <textarea readOnly value={sharedPlain.value} style={{ width: '100%', minHeight: 80 }} />
            </label>
          </p>
          <p>
            <em>Decrypted with your RSA private key (hybrid: RSA-OAEP + AES-GCM).</em>
          </p>
          <button onClick={() => setSharedSelected(null)}>Back</button>
        </div>
      )}

      <MfaSetup enabled={mfaEnabled} onChanged={setMfaEnabled} />

      {user.role === 'admin' && <AdminPanel meId={user.id} />}
    </div>
  );
}
