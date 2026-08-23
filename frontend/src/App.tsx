import { useEffect, useState } from 'react';
import { api, SESSION_EXPIRED_EVENT } from './lib/api';
import { clearKeys } from './lib/keyring';
import type { AuthConfig, User } from './types';
import GuestView from './components/GuestView';
import UnlockView from './components/UnlockView';
import OidcSetupView from './components/OidcSetupView';
import Dashboard from './components/Dashboard';

type Status = 'checking' | 'guest' | 'locked' | 'unlocked';

export default function App() {
  const [status, setStatus] = useState<Status>('checking');
  const [user, setUser] = useState<User | null>(null);
  const [config, setConfig] = useState<AuthConfig | null>(null);

  useEffect(() => {
    (async () => {
      let cfg: AuthConfig | null = null;
      try {
        cfg = await api<AuthConfig>('/auth/config');
      } catch {
        setConfig(null);
      }
      setConfig(cfg);

      try {
        const me = await api<{ user: User }>('/auth/me');
        setUser(me.user);
        setStatus('locked');
      } catch {
        setStatus('guest');
      }
    })();
  }, []);

  useEffect(() => {
    function handleSessionExpired() {
      clearKeys();
      setUser(null);
      setStatus('guest');
    }
    window.addEventListener(SESSION_EXPIRED_EVENT, handleSessionExpired);
    return () => window.removeEventListener(SESSION_EXPIRED_EVENT, handleSessionExpired);
  }, []);

  async function handleLogout() {
    try {
      await api('/auth/logout', { method: 'POST' });
    } catch {
      clearKeys();
    }
    clearKeys();
    setUser(null);
    setStatus('guest');
  }

  if (status === 'checking') return <p style={{ fontFamily: 'sans-serif', padding: '2rem' }}>Loading…</p>;

  if (status === 'guest') {
    return config ? <GuestView config={config} onAuthed={(u) => { setUser(u); setStatus('unlocked'); }} /> : null;
  }

  if (status === 'locked' && user) {
    if (user.masterSalt === null && config) {
      return <OidcSetupView user={user} config={config} onDone={(u) => { setUser(u); setStatus('unlocked'); }} onLogout={handleLogout} />;
    }
    return <UnlockView user={user} onUnlocked={() => setStatus('unlocked')} onLogout={handleLogout} />;
  }

  if (user) {
    return <Dashboard user={user} onLogout={handleLogout} />;
  }

  return null;
}
