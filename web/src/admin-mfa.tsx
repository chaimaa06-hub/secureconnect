import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Mail } from 'lucide-react';
import { api, errorText, type Employee, type Workspace } from './session';
import { Brand, Notice } from './ui';

export function AdminMfa({ workspace, onSignOut }: { workspace: Workspace; onSignOut: () => void }) {
  const [error, setError] = useState('');
  const [sent, setSent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [deadline, setDeadline] = useState(0);
  const [now, setNow] = useState(Date.now);
  const remaining = Math.max(0, Math.ceil((deadline - now) / 1000));
  const token = workspace.token;

  const sendCode = useCallback(async () => {
    setBusy(true); setError('');
    try {
      const { retry_after } = await api<{ retry_after: number }>('mfa/send-code', {}, token);
      const start = Date.now();
      setNow(start);
      setDeadline(start + retry_after * 1000);
      setSent(true);
    } catch (failure) { setError(errorText(failure)); }
    finally { setBusy(false); }
  }, [token]);

  useEffect(() => { void sendCode(); }, [sendCode]);
  useEffect(() => {
    if (!deadline) return;
    const timer = window.setInterval(() => {
      const instant = Date.now();
      setNow(instant);
      if (instant >= deadline) window.clearInterval(timer);
    }, 1000);
    return () => window.clearInterval(timer);
  }, [deadline]);

  async function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const code = new FormData(event.currentTarget).get('code');
    setBusy(true); setError('');
    try {
      const { profile } = await api<{ profile: Employee }>('mfa/verify', { code }, token);
      workspace.completeMfa(profile);
    } catch (failure) { setError(errorText(failure)); }
    finally { setBusy(false); }
  }

  return <div className="auth-page"><header><Brand /></header><main className="auth-card fields">
    <div className="auth-icon"><Mail /></div><h1>Administrator verification</h1>
    <p>Open the email for {workspace.email} and enter the six-digit sign-in code. The code expires after five minutes.</p>
    <Notice message={error} />
    <Notice message={sent && !error ? 'Verification email sent.' : ''} success />
    <form className="fields" onSubmit={verify}>
      <label className="field">Email sign-in code<input name="code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} required /></label>
      <button className="button primary full" disabled={busy}>Verify code</button>
    </form>
    <button className="button secondary full" disabled={busy || remaining > 0} onClick={() => void sendCode()}>
      {remaining ? `Send a new code in ${remaining}s` : 'Send a new code'}
    </button>
    <button className="link-button" onClick={onSignOut}>Sign out</button>
  </main></div>;
}
