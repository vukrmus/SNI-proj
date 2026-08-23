import { useCallback, useEffect, useState } from 'react';
import { api } from '../lib/api';
import type { AdminUser, Policy, AuditEntry } from '../types';

interface Props {
  meId: string;
}

const ROLES: AdminUser['role'][] = ['developer', 'team_lead', 'admin'];

const POLICY_LABELS: Record<string, string> = {
  min_password_length: 'Minimum master password length',
  rotation_days: 'Secret rotation period (days)',
  session_duration_min: 'Session duration (minutes)',
  access_token_ttl_sec: 'Access token TTL (seconds)',
  mfa_required: 'Require MFA for all users',
  honeypot_endpoint_enabled: 'Enable vulnerable honeypot endpoint (testing)',
};

export default function AdminPanel({ meId }: Props) {
  const [tab, setTab] = useState<'users' | 'policies' | 'audit'>('users');
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [verifyResult, setVerifyResult] = useState<{ valid: boolean; total: number; brokenAtId?: number | null } | null>(null);
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [edits, setEdits] = useState<Record<string, string | boolean>>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadUsers = useCallback(async () => {
    try {
      const res = await api<{ users: AdminUser[] }>('/admin/users');
      setUsers(res.users);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const loadPolicies = useCallback(async () => {
    try {
      const res = await api<{ policies: Policy[] }>('/admin/policies');
      setPolicies(res.policies);
      setEdits(
        Object.fromEntries(res.policies.map((p) => [p.key, typeof p.value === 'number' ? String(p.value) : p.value]))
      );
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const loadAudit = useCallback(async () => {
    try {
      const res = await api<{ entries: AuditEntry[] }>('/admin/audit?limit=50');
      setAudit(res.entries);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    if (tab === 'users') void loadUsers();
    else if (tab === 'policies') void loadPolicies();
    else void loadAudit();
  }, [tab, loadUsers, loadPolicies, loadAudit]);

  async function changeRole(targetId: string, role: AdminUser['role']) {
    setBusy(true);
    setError(null);
    try {
      await api(`/admin/users/${targetId}/role`, {
        method: 'PUT',
        body: JSON.stringify({ role }),
      });
      await loadUsers();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function unfreeze(targetId: string) {
    setBusy(true);
    setError(null);
    try {
      await api(`/admin/users/${targetId}/unfreeze`, { method: 'POST' });
      await loadUsers();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function verifyAudit() {
    setVerifyBusy(true);
    setError(null);
    try {
      const res = await api<{ ok: boolean; valid: boolean; total: number; brokenAtId?: number | null }>(
        '/admin/audit/verify'
      );
      setVerifyResult(res);
      await loadAudit();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setVerifyBusy(false);
    }
  }

  async function savePolicy(p: Policy) {
    const raw = edits[p.key];
    const value = typeof p.value === 'boolean' ? raw : Number(raw);
    setBusy(true);
    setError(null);
    try {
      await api('/admin/policies', {
        method: 'PUT',
        body: JSON.stringify({ key: p.key, value }),
      });
      await loadPolicies();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section style={{ border: '1px solid #ccc', padding: '1rem', marginTop: '2rem' }}>
      <h3>Administration</h3>
      <p>
        <button type="button" onClick={() => setTab('users')} disabled={tab === 'users'}>
          Users
        </button>{' '}
        <button type="button" onClick={() => setTab('policies')} disabled={tab === 'policies'}>
          Policies
        </button>{' '}
        <button type="button" onClick={() => setTab('audit')} disabled={tab === 'audit'}>
          Audit
        </button>
      </p>
      {error && <p style={{ color: 'red' }}>Error: {error}</p>}

      {tab === 'users' && (
        <ul style={{ listStyle: 'none', padding: 0 }}>
          {users.map((u) => (
            <li key={u.id} style={{ marginBottom: '0.5rem' }}>
              <span>
                <strong>{u.username}</strong> ({u.role})
                {u.totpEnabled ? ' · MFA' : ''}
                {u.isFrozen ? ' · FROZEN' : ''}
                {u.id === meId && ' · (you)'}
              </span>
              {u.id !== meId && (
                <span style={{ marginLeft: '0.5rem' }}>
                  {ROLES.filter((r) => r !== u.role).map((r) => (
                    <button key={r} type="button" onClick={() => void changeRole(u.id, r)} disabled={busy}>
                      Make {r === 'team_lead' ? 'Team Lead' : r}
                    </button>
                  ))}
                </span>
              )}
              {u.isFrozen && (
                <button type="button" onClick={() => void unfreeze(u.id)} disabled={busy} style={{ marginLeft: '0.5rem' }}>
                  Unfreeze
                </button>
              )}
            </li>
          ))}
        </ul>
      )}

      {tab === 'policies' && (
        <ul style={{ listStyle: 'none', padding: 0 }}>
          {policies.map((p) => (
            <li key={p.key} style={{ marginBottom: '0.75rem' }}>
              <label>
                <strong>{POLICY_LABELS[p.key] ?? p.key}</strong>
                {typeof p.value === 'boolean' ? (
                  <input
                    type="checkbox"
                    checked={Boolean(edits[p.key])}
                    onChange={(e) => setEdits((prev) => ({ ...prev, [p.key]: e.target.checked }))}
                    style={{ marginLeft: '0.5rem' }}
                  />
                ) : (
                  <input
                    type="number"
                    value={String(edits[p.key] ?? '')}
                    onChange={(e) => setEdits((prev) => ({ ...prev, [p.key]: e.target.value }))}
                    style={{ marginLeft: '0.5rem', width: 90 }}
                  />
                )}{' '}
                <button type="button" onClick={() => void savePolicy(p)} disabled={busy}>
                  Save
                </button>
                <small style={{ display: 'block', color: '#666' }}>Updated: {p.updatedAt.slice(0, 19).replace('T', ' ')}</small>
              </label>
            </li>
          ))}
        </ul>
      )}

      {tab === 'audit' && (
        <>
          <p>
            <button type="button" onClick={() => void verifyAudit()} disabled={verifyBusy}>
              {verifyBusy ? 'Verifying…' : 'Verify audit chain'}
            </button>
            {verifyResult && (
              <span style={{ marginLeft: '0.5rem', color: verifyResult.valid ? 'green' : 'red' }}>
                {verifyResult.valid
                  ? `Chain valid (${verifyResult.total} entries)`
                  : `Chain BROKEN at entry ${verifyResult.brokenAtId} (${verifyResult.total} entries)`}
              </span>
            )}
          </p>
          <ul style={{ listStyle: 'none', padding: 0, fontSize: '0.9rem' }}>
            {audit.map((e) => (
              <li key={e.id} style={{ marginBottom: '0.4rem' }}>
                <span style={{ color: e.action === 'honeypot.triggered' ? 'red' : 'inherit' }}>
                  <strong>{e.action}</strong>
                </span>{' '}
                · {e.createdAt.slice(0, 19).replace('T', ' ')}
                {e.ip ? ` · ip ${e.ip}` : ''}
                {e.userId ? ` · user ${e.userId.slice(0, 8)}` : ''}
                {e.details ? ` · ${JSON.stringify(e.details)}` : ''}
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
