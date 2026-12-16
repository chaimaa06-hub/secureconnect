import { useEffect, useState, type FormEvent, type ReactNode } from 'react';
import { Eye, EyeOff, Globe2, KeyRound, LockKeyhole, Mail, MessageCircle, ShieldCheck, UsersRound } from 'lucide-react';
import { Link, useNavigate } from 'react-router-dom';
import { aliasIdentity, createIdentity, getIdentity, importIdentity, installRecoveredIdentity, proof, stageBrowserRecovery } from './crypto';
import { api, errorText, Workspace } from './session';
import { avatarFile, Brand, Modal, Notice } from './ui';

interface VerificationDelivery { sent: boolean; error: string; retry_after: number }
export interface Enrollment extends VerificationDelivery {
  email: string; enrollment: string; delivery?: Promise<VerificationDelivery>;
}

function Illustration() {
  return <div className="visual" aria-hidden="true">
    <div className="visual-grid" /><div className="orbit orbit-outer" /><div className="orbit orbit-inner" />
    <div className="visual-node visual-one"><MessageCircle size={28} /></div>
    <div className="visual-node visual-two"><UsersRound size={28} /></div>
    <div className="visual-node visual-three"><KeyRound size={23} /></div>
    <div className="visual-node visual-four"><Globe2 size={23} /></div>
    <div className="visual-shield"><ShieldCheck size={82} strokeWidth={1.4} /></div>
    <span className="visual-spark spark-one" /><span className="visual-spark spark-two" /><span className="visual-spark spark-three" />
  </div>;
}

export function Welcome() {
  return <div className="welcome"><header><Brand /><nav><Link className="button quiet" to="/login">Sign in</Link><Link className="button primary" to="/register">Create account</Link></nav></header>
    <main className="welcome-main"><div className="welcome-copy">
      <div className="eyebrow"><ShieldCheck size={16} /> Private messaging for teams</div>
      <h1>Secure conversations.<br /><em>Connected teams.</em></h1>
      <p>Keep workplace chats, groups and confidential files together in a secure browser workspace.</p>
      <div className="welcome-actions"><Link className="button primary" to="/login">Sign in</Link><Link className="button secondary" to="/register">Create account</Link></div>
    </div><Illustration /></main>
    <div className="welcome-features">
      <div><LockKeyhole /><span><strong>Private by design</strong><small>End-to-end encrypted conversations and files.</small></span></div>
      <div><UsersRound /><span><strong>Built for your team</strong><small>Find colleagues and organize work in groups.</small></span></div>
      <div><Globe2 /><span><strong>Work from anywhere</strong><small>Open your workspace on the web.</small></span></div>
    </div>
  </div>;
}

function AuthCard({ heading, intro, wide = false, icon, children }: { heading: string; intro?: string; wide?: boolean; icon?: ReactNode; children: ReactNode }) {
  return <div className="auth-page"><header><Brand /></header><main className={`auth-card ${wide ? 'auth-wide' : ''}`}>
    {icon && <div className="auth-icon">{icon}</div>}
    <h1>{heading}</h1>{intro && <p className="auth-intro">{intro}</p>}{children}</main></div>;
}

function Password({ id, label, name, autoComplete, onChange }: { id: string; label: string; name: string; autoComplete: string; onChange?: (value: string) => void }) {
  const [show, setShow] = useState(false);
  return <label className="field" htmlFor={id}>{label}<span className="password-input" ><input required maxLength={128} id={id} name={name} type={show ? 'text' : 'password'} autoComplete={autoComplete} onChange={event => onChange?.(event.target.value)} />
    <button className="icon" type="button" onClick={() => setShow(!show)} aria-label={show ? 'Hide password' : 'Show password'}>{show ? <EyeOff size={18} /> : <Eye size={18} />}</button></span></label>;
}

export function SignIn({ onSession, onEnrollment }: { onSession: (value: Workspace) => void; onEnrollment: (value: Enrollment) => void }) {
  const navigate = useNavigate();
  const [address, setAddress] = useState(() => localStorage.getItem('secureconnect.email') || '');
  const [remember, setRemember] = useState(Boolean(address));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [restore, setRestore] = useState(false);

  async function authenticate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true); setError('');
    try {
      const data = new FormData(event.currentTarget);
      const email = address.trim().toLowerCase();
      if (remember) localStorage.setItem('secureconnect.email', email);
      else localStorage.removeItem('secureconnect.email');
      const result = await api<{ state: string; name: string; ticket: string; enrollment: string }>('login', { email, password: data.get('password') });
      if (result.state === 'unverified') {
        onEnrollment({ email, enrollment: result.enrollment, sent: false, error: '', retry_after: 0 });
        navigate('/check-email');
        return;
      }
      if (result.state !== 'active') throw new Error(result.state === 'disabled' ? 'Your account is suspended. Contact your administrator.' :
        result.state === 'rejected' ? 'Your registration was rejected. Contact your administrator.' : 'Your organization still needs to approve your account.');
      const identity = await getIdentity(email);
      if (!identity) throw new Error('Your encryption keys are missing from this browser. Restore a recovery file to continue.');
      const next = new Workspace(result.name, email, identity, result.ticket);
      await new Promise<void>((resolve, reject) => {
        const stop = next.subscribe(() => {
          const state = next.snapshot();
          if (state.status === 'online') { stop(); resolve(); }
          else if (state.status === 'closed') { stop(); reject(new Error(state.problem)); }
        });
        next.start().catch(error => { stop(); reject(error); });
      });
      onSession(next); navigate('/chat');
    } catch (failure) { setError(errorText(failure)); } finally { setBusy(false); }
  }

  return <AuthCard heading="Welcome back" intro="Sign in to your secure workspace.">
    <form className="fields" onSubmit={authenticate}>
      <label className="field">Email address<input autoComplete="email" type="email" value={address} onChange={event => setAddress(event.target.value)} required /></label>
      <Password id="signin-password" name="password" label="Password" autoComplete="current-password" />
      <div className="form-between"><label className="check"><input type="checkbox" checked={remember} onChange={event => setRemember(event.target.checked)} />Remember me</label><Link to="/forgot-password">Forgot password?</Link></div>
      <Notice message={error} />
      {error.includes('encryption keys are missing') && <button className="button secondary" type="button" onClick={() => setRestore(true)}>Restore browser keys</button>}
      <button className="button primary full" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
    </form><p className="auth-bottom">New to SecureConnect? <Link to="/register">Create account</Link></p>
    {restore && <Modal title="Restore browser keys" onClose={() => setRestore(false)}><Recovery email={address} onDone={() => { setRestore(false); setError(''); }} /></Modal>}
  </AuthCard>;
}

export function Recovery({ email, onDone }: { email: string; onDone: () => void }) {
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  async function restore(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    setBusy(true); setError('');
    try { await importIdentity(email, data.get('file') as File, String(data.get('passphrase'))); onDone(); }
    catch (failure) { setError(errorText(failure)); } finally { setBusy(false); }
  }
  return <form className="fields" onSubmit={restore}>
    <p>The recovery file and its separate passphrase are opened on this device.</p>
    <label className="field">Encrypted backup<input type="file" name="file" accept=".scbackup,application/json" required /></label>
    <Password id="recovery-passphrase" label="Recovery passphrase" name="passphrase" autoComplete="off" />
    <Notice message={error} /><button className="button primary" disabled={busy}>{busy ? 'Restoring…' : 'Restore browser keys'}</button>
  </form>;
}

export function RecoverBrowser() {
  const navigate = useNavigate();
  const [grant] = useState(() => new URLSearchParams(location.hash.slice(1)).get('token') ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [done, setDone] = useState(false);
  const validGrant = /^[A-Za-z0-9_-]{43}$/.test(grant);

  async function recover(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const email = String(data.get('email')).trim().toLowerCase();
    setBusy(true); setError('');
    try {
      const login = await api<{ state: string; name: string; ticket: string }>('login', { email, password: data.get('password') });
      if (login.state !== 'active') throw new Error('Ce compte doit être actif pour remplacer ses clés.');
      const { identity, challenge } = await stageBrowserRecovery(grant);
      await api('recover-browser', {
        grant, ticket: login.ticket, public_key: identity.public_key, signing_key: identity.signing_key,
        proof: await proof(identity, login.name, challenge, 'browser-recovery'),
      });
      await installRecoveredIdentity(email, identity);
      navigate('/recover-browser', { replace: true });
      setDone(true);
    } catch (failure) { setError(errorText(failure)); }
    finally { setBusy(false); }
  }

  return <AuthCard heading="Remplacer les clés du navigateur" icon={<KeyRound />}>
    {done ? <>
      <Notice message="Les nouvelles clés sont associées à ton compte." success />
      <Link className="button primary full" to="/login">Se connecter à SecureConnect</Link>
    </> : validGrant ? <form className="fields" onSubmit={recover}>
      <p>Le remplacement conserve ton compte et son mot de passe. Les anciens échanges restent liés aux clés d’origine.</p>
      <label className="field">Adresse e-mail<input type="email" name="email" autoComplete="username" required /></label>
      <Password id="browser-recovery-password" name="password" label="Mot de passe actuel" autoComplete="current-password" />
      <Notice message={error} />
      <button className="button primary" disabled={busy}>{busy ? 'Remplacement en cours…' : 'Remplacer mes clés'}</button>
    </form> : <Notice message="Ouvre le lien de remplacement reçu par e-mail." />}
  </AuthCard>;
}

function scorePassword(password: string) {
  if (!password.length) return 0;
  const unique = new Set(password.toLowerCase()).size;
  if (password.length < 12 || unique < 6 || /^(password|123456|qwerty|secureconnect)/i.test(password)) return 1;
  return password.length >= 20 && unique > 10 ? 4 : password.length >= 15 && unique > 7 ? 3 : 2;
}

export function Register({ onEnrollment }: { onEnrollment: (value: Enrollment) => void }) {
  const navigate = useNavigate();
  const [departments, setDepartments] = useState<string[]>([]);
  const [error, setError] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [showInvite, setShowInvite] = useState(window.location.hash.startsWith('#invite='));
  const defaultInvite = new URLSearchParams(window.location.hash.slice(1)).get('invite') || '';
  const score = scorePassword(password);
  useEffect(() => { api<{ departments: string[] }>('departments').then(result => setDepartments(result.departments)).catch(failure => setError(errorText(failure))); }, []);

  async function register(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setError('');
    const data = new FormData(event.currentTarget);
    const email = String(data.get('email')).trim().toLowerCase();
    if (password !== data.get('confirmation')) { setError('The passwords must match.'); return; }
    if (score < 2) { setError('Choose a longer, less predictable passphrase.'); return; }
    setBusy(true);
    try {
      const identity = await createIdentity(email);
      const result = await api<Enrollment>('register', { email, password, first: data.get('first'), last: data.get('last'),
        title: data.get('title'), department: data.get('department'), invite: data.get('invite') || '',
        avatar: await avatarFile(data.get('avatar') instanceof File && (data.get('avatar') as File).size ? data.get('avatar') as File : undefined),
        public_key: identity.public_key, signing_key: identity.signing_key }, undefined, new URLSearchParams({ delivery: 'deferred' }));
      const delivery = result.sent || result.error ? undefined
        : api<Omit<VerificationDelivery, 'error'>>('resend', { enrollment: result.enrollment }).then(
          value => ({ ...value, error: '' }), failure => ({ sent: false, retry_after: 0, error: errorText(failure) }));
      onEnrollment({ ...result, delivery });
      navigate('/check-email');
    } catch (failure) { setError(errorText(failure)); } finally { setBusy(false); }
  }

  return <AuthCard heading="Create your account" intro="Join your organization’s secure workspace." wide>
    <form className="fields" onSubmit={register}>
      <div className="form-grid"><label className="field">First name<input name="first" autoComplete="given-name" maxLength={80} required /></label><label className="field">Last name<input name="last" autoComplete="family-name" maxLength={80} required /></label></div>
      <label className="field">Email address<input type="email" name="email" autoComplete="email" required /></label>
      <div className="form-grid"><label className="field">Department<select name="department" defaultValue="" required><option value="" disabled>Select department</option>{departments.map(name => <option key={name}>{name}</option>)}</select></label>
        <label className="field">Job title<input name="title" autoComplete="organization-title" maxLength={80} required /></label></div>
      <Password id="register-password" label="Password" name="password" autoComplete="new-password" onChange={setPassword} />
      <div className="strength" data-score={score} aria-live="polite"><div>{[1, 2, 3, 4].map(i => <span key={i} className={i <= score ? 'filled' : ''} />)}</div><small>{['Use a passphrase of at least 12 characters.', 'Weak', 'Fair', 'Good', 'Strong'][score]}</small></div>
      <Password id="register-confirmation" label="Confirm password" name="confirmation" autoComplete="new-password" />
      <div className="form-between"><label className="field photo-field">Profile photo <small>Optional</small><input type="file" name="avatar" accept="image/png,image/jpeg,image/webp" /></label>
        {!showInvite && <button className="link-button" type="button" onClick={() => setShowInvite(true)}>Use invite code</button>}</div>
      {showInvite && <label className="field">Invitation code<input name="invite" defaultValue={defaultInvite} autoComplete="off" /></label>}
      <Notice message={error} /><button className="button primary full" disabled={busy}>{busy ? 'Creating your keys…' : 'Create account'}</button>
    </form><p className="auth-bottom">Already have an account? <Link to="/login">Sign in</Link></p>
  </AuthCard>;
}

export function CheckEmail({ initial, onUpdate }: { initial: Enrollment | null; onUpdate: (value: Enrollment) => void }) {
  const [state, setState] = useState('unverified');
  const [error, setError] = useState(initial?.error || '');
  const [deadline, setDeadline] = useState(() => Date.now() + (initial?.retry_after || 0) * 1000);
  const [now, setNow] = useState(Date.now());
  const [changing, setChanging] = useState(false);
  const [busy, setBusy] = useState(false);
  const wait = Math.max(0, Math.ceil((deadline - now) / 1000));
  const enrollment = initial?.enrollment || '';
  const sending = Boolean(initial?.delivery);
  useEffect(() => {
    if (!initial?.delivery) return;
    let mounted = true;
    void initial.delivery.then(result => {
      if (!mounted) return;
      const currentTime = Date.now();
      setDeadline(currentTime + result.retry_after * 1000);
      setNow(currentTime);
      setError(current => current || result.error);
      onUpdate({ ...initial, ...result, delivery: undefined });
    });
    return () => { mounted = false; };
  }, [initial, onUpdate]);
  useEffect(() => {
    if (!enrollment) return;
    let mounted = true;
    let sending = false;
    const timer = setInterval(() => {
      setNow(Date.now());
      if (sending) return;
      sending = true;
      api<{ state: string }>('enrollment', { enrollment }).then(value => {
        if (mounted) setState(current => current === 'unverified' ? value.state : current);
      }).catch(() => {}).finally(() => { sending = false; });
    }, 1300);
    return () => { mounted = false; clearInterval(timer); };
  }, [enrollment]);

  async function verifyCode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const code = new FormData(event.currentTarget).get('code');
    setBusy(true); setError('');
    try {
      const result = await api<{ state: string }>('verify-code', { enrollment, code });
      setState(result.state);
    } catch (failure) { setError(errorText(failure)); } finally { setBusy(false); }
  }

  async function action(route: string, address?: string) {
    if (!initial) return;
    setBusy(true); setError('');
    try {
      if (address) {
        const local = await getIdentity(initial.email);
        const prior = await getIdentity(address);
        if (local && prior && prior.signing_key !== local.signing_key) throw new Error('This browser already holds another identity for that address.');
        if (local) await aliasIdentity(address, local);
      }
      const result = await api<Partial<Enrollment>>(route, { enrollment, ...(address ? { email: address } : {}) });
      onUpdate({ ...initial, ...result });
      setDeadline(Date.now() + (result.retry_after || 0) * 1000); setNow(Date.now());
      if (result.error) setError(result.error);
      setChanging(false);
    } catch (failure) { setError(errorText(failure)); } finally { setBusy(false); }
  }
  if (!initial) return <AuthCard heading="Check your email" intro="Sign in to resume your pending verification."><Link className="button primary full" to="/login">Back to sign in</Link></AuthCard>;
  if (state === 'active' || state === 'pending') return <AuthCard icon={<ShieldCheck />} heading="Email successfully verified!" intro={state === 'active' ? 'Your workspace is ready.' : 'Your email is verified. Your organization still needs to approve your membership.'}>
    <Link className="button primary full" to="/login">Continue to SecureConnect</Link></AuthCard>;
  return <AuthCard heading="Check your email" icon={<Mail />} intro={initial.sent ? `Enter the six-digit code sent to ${initial.email}, or open the verification link in the same email.` : `Verify ${initial.email} with the code or link in your email.`}>
    {sending && <p role="status">Sending your verification email…</p>}
    <Notice message={error} />
    <form className="fields" onSubmit={verifyCode}>
      <label className="field">Email verification code<input name="code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} required /></label>
      <button className="button primary full" disabled={busy}>Verify email code</button>
    </form>
    <div className="fields" style={{ marginTop: '1rem' }}><button className="button secondary full" disabled={busy || sending || wait > 0} onClick={() => void action('resend')}>
      {wait ? `Resend in ${wait}s` : 'Resend verification email'}</button>
      <button className="button secondary full" disabled={busy || sending} onClick={() => setChanging(true)}>Change email address</button><Link className="auth-bottom" to="/login">Back to sign in</Link></div>
    {changing && <Modal title="Change email address" onClose={() => setChanging(false)}>
      <form className="fields" onSubmit={event => { event.preventDefault(); void action('change-email', String(new FormData(event.currentTarget).get('email')).trim().toLowerCase()); }}>
        <label className="field">New email address<input name="email" type="email" required /></label>
        <Notice message={error} /><button className="button primary" disabled={busy}>Send verification email</button></form>
    </Modal>}
  </AuthCard>;
}

export function Forgot() {
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError(''); setNotice('');
    try { setNotice((await api<{ message: string }>('forgot', { email: new FormData(event.currentTarget).get('email') })).message); }
    catch (failure) { setError(errorText(failure)); } finally { setBusy(false); }
  }
  return <AuthCard heading="Reset your password" intro="Request a secure reset link for your account." icon={<KeyRound />}>
    <form className="fields" onSubmit={submit}><label className="field">Email address<input type="email" name="email" autoComplete="email" required /></label>
      <Notice message={error} /><Notice message={notice} success /><button className="button primary" disabled={busy}>Send reset link</button></form>
    <p className="auth-bottom"><Link to="/login">Back to sign in</Link></p></AuthCard>;
}
