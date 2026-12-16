import { useEffect, useState, type FormEvent } from 'react';
import { Activity, ArrowDownToLine, Copy, FileKey, FlaskConical, LockKeyhole, Mail, Network, ShieldCheck, UsersRound } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Link, useNavigate } from 'react-router-dom';
import { exportIdentity, pairFingerprint } from './crypto';
import { api, errorText, fullName, roleLabel, type Employee, type Workspace } from './session';
import { Avatar, avatarFile, downloadFile, Empty, Modal, Notice } from './ui';

export function Profile({ workspace, person, onSignOut }: { workspace: Workspace; person: Employee; onSignOut: () => void }) {
  const [fingerprint, setFingerprint] = useState('');
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [busy, setBusy] = useState(false);
  const [backup, setBackup] = useState(false);
  useEffect(() => { pairFingerprint(workspace.identity).then(setFingerprint).catch(failure => setError(errorText(failure))); }, [workspace]);

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError(''); setSuccess('');
    const values = new FormData(event.currentTarget);
    const image = values.get('avatar');
    try {
      const updated = await api<Employee>('profile', { first: values.get('first'), last: values.get('last'), title: values.get('title'), status: values.get('status'),
        avatar: image instanceof File && image.size ? await avatarFile(image) : person.avatar }, workspace.token);
      workspace.profile(updated); setSuccess('Profile updated.');
    } catch (failure) { setError(errorText(failure)); } finally { setBusy(false); }
  }

  async function copy() {
    try { await navigator.clipboard.writeText(fingerprint); setSuccess('Fingerprint copied.'); }
    catch (failure) { setError(errorText(failure)); }
  }

  return <main className="workspace-content"><section className="subpage content-narrow"><header><h1>Profile</h1><p>Your employee profile and browser identity.</p></header>
    <div className="card profile-heading"><Avatar person={person} size="large" /><div><h2>{fullName(person)}</h2><p>{person.email}</p><span className="admin-badge">{roleLabel(person.role)}</span></div><button className="button secondary" onClick={onSignOut}>Sign out</button></div>
    <Notice message={error} /><Notice message={success} success />
    <form className="card fields" onSubmit={save}><h2>Personal information</h2>
      <div className="form-grid"><label className="field">First name<input name="first" defaultValue={person.first} required /></label><label className="field">Last name<input name="last" defaultValue={person.last} required /></label></div>
      <div className="form-grid"><label className="field">Job title<input name="title" defaultValue={person.title} required /></label><label className="field">Department<input value={person.department || 'Not assigned'} readOnly /></label></div>
      <label className="field">Personal status<input name="status" defaultValue={person.status} maxLength={120} /></label>
      <label className="field">Profile photo<input name="avatar" type="file" accept="image/png,image/jpeg,image/webp" /></label>
      <button className="button primary" disabled={busy}>{busy ? 'Saving…' : 'Save profile'}</button>
    </form>
    <section className="card fields"><h2><ShieldCheck size={19} /> Security fingerprint</h2><p>You can compare this fingerprint with a colleague through a trusted channel.</p>
      <label className="field">Your fingerprint<input aria-label="Your fingerprint" readOnly value={fingerprint} className="mono" /></label>
      <div className="cluster"><button className="button secondary" onClick={() => void copy()} disabled={!fingerprint}><Copy size={16} /> Copy fingerprint</button>
        <button className="button secondary" onClick={() => setBackup(true)}><FileKey size={16} /> Export encrypted backup</button></div>
    </section>
    {backup && <Modal title="Export browser identity" onClose={() => setBackup(false)}>
      <BackupForm workspace={workspace} close={() => setBackup(false)} />
    </Modal>}
  </section></main>;
}

function BackupForm({ workspace, close }: { workspace: Workspace; close: () => void }) {
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  async function backup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError('');
    const data = new FormData(event.currentTarget);
    const phrase = String(data.get('phrase'));
    if (phrase !== data.get('confirm')) { setError('The recovery passphrases must match.'); setBusy(false); return; }
    try {
      downloadFile(new Blob([await exportIdentity(workspace.email, workspace.identity, phrase)], { type: 'application/json' }), 'secureconnect-identity.scbackup');
      close();
    } catch (failure) { setError(errorText(failure)); } finally { setBusy(false); }
  }
  return <form className="fields" onSubmit={backup}><p>Keep this file and its passphrase separately. Choose a different passphrase from your account password.</p>
    <label className="field">Recovery passphrase<input name="phrase" minLength={14} type="password" required autoComplete="new-password" /></label>
    <label className="field">Confirm recovery passphrase<input name="confirm" type="password" required autoComplete="new-password" /></label>
    <Notice message={error} /><button className="button primary" disabled={busy}>{busy ? 'Encrypting…' : 'Download encrypted backup'}</button></form>;
}

type Device = { id: string; created: number; expires: number; current: boolean };
export function Settings({ workspace, dark, setDark, onSignOut }: { workspace: Workspace; dark: boolean; setDark: (value: boolean) => void; onSignOut: () => void }) {
  const [sessions, setSessions] = useState<Device[]>([]);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [sounds, setSounds] = useState(() => localStorage.getItem('secureconnect.sounds') === 'true');
  const date = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  async function refresh() { setSessions((await api<{ sessions: Device[] }>('devices', undefined, workspace.token)).sessions); }
  useEffect(() => { void refresh().catch(failure => setError(errorText(failure))); }, [workspace]);
  async function password(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError('');
    const fields = new FormData(event.currentTarget);
    try {
      if (fields.get('password') !== fields.get('confirm')) throw new Error('The new passwords must match.');
      await api('password', { current: fields.get('current'), password: fields.get('password') }, workspace.token);
      onSignOut();
    } catch (failure) { setError(errorText(failure)); } finally { setBusy(false); }
  }
  return <main className="workspace-content"><section className="subpage content-narrow"><header><h1>Settings</h1><p>Manage your appearance and active browser sessions.</p></header>
    <Notice message={error} /><div className="card fields"><h2>Appearance</h2><label className="field">Theme<select value={dark ? 'dark' : 'light'} onChange={event => setDark(event.target.value === 'dark')}><option value="light">Light</option><option value="dark">Dark</option></select></label>
      <label className="check"><input type="checkbox" checked={sounds} onChange={event => { setSounds(event.target.checked); localStorage.setItem('secureconnect.sounds', String(event.target.checked)); }} /> Play a sound for new messages</label></div>
    <section className="card fields"><h2>Browser sessions</h2>{sessions.map(session => <div className="session-row" key={session.id}><div><strong>{session.current ? 'Current browser' : 'Browser session'}</strong><p>{date.format(session.created * 1000)}</p></div>
      {!session.current && <button className="button secondary" onClick={() => void api('devices/revoke', { id: session.id }, workspace.token).then(refresh).catch(failure => setError(errorText(failure)))}>Revoke</button>}</div>)}</section>
    <form className="card fields" onSubmit={password}><h2>Change account password</h2>
      <label className="field">Current password<input type="password" name="current" autoComplete="current-password" required /></label>
      <label className="field">New password<input type="password" name="password" autoComplete="new-password" minLength={12} required /></label>
      <label className="field">Confirm new password<input type="password" name="confirm" autoComplete="new-password" required /></label>
      <button className="button primary" disabled={busy}>Update password</button></form>
    <Link className="button secondary" to="/profile"><FileKey size={17} /> Manage identity and backup</Link>
  </section></main>;
}

const modes = [
  ['plaintext', 'Plaintext observation'], ['encrypted', 'Encrypted observation'], ['tampered', 'Altered message'], ['wrong_key', 'Incorrect decryption key'],
  ['replay', 'Repeated message ID'], ['identity', 'Unexpected signing identity'], ['substitution', 'Key fingerprint verification'], ['file', 'Altered file chunk'], ['cmac', 'AES-CMAC and AES-GCM'],
] as const;
interface Experiment { title: string; status: string; fixture: string; message: string; nonce: string; tag: string; elapsed_ms: number; description: string; events: string[] }
interface Measurement { algorithm: string; operation: string; bytes: number; protected_bytes: number; mean_ms: number; median_ms: number; stdev_ms: number; mib_s: number }
type BenchmarkStatus = { state: 'idle' | 'failed' } | { state: 'running'; sizes: number[]; repetitions: number }
  | { state: 'complete'; results: Measurement[] };
const samples = [1024, 100 * 1024, 1024 ** 2, 10 * 1024 ** 2, 50 * 1024 ** 2];
const sampleLabels = ['1 KiB', '100 KiB', '1 MiB', '10 MiB', '50 MiB'];

export function SecurityLab({ workspace, analytics = false }: { workspace: Workspace; analytics?: boolean }) {
  const navigate = useNavigate();
  const [mode, setMode] = useState<string>('plaintext');
  const [observed, setObserved] = useState<Experiment | null>(null);
  const [measurements, setMeasurements] = useState<Measurement[]>([]);
  const [sizes, setSizes] = useState<number[]>([samples[0], samples[1], samples[2]]);
  const [repetitions, setRepetitions] = useState(3);
  const [busy, setBusy] = useState(false);
  const [benchmarkRunning, setBenchmarkRunning] = useState(false);
  const [benchmarkRequest, setBenchmarkRequest] = useState(0);
  const [error, setError] = useState('');
  const labBusy = busy || (analytics && benchmarkRunning);
  const largestMeasuredFixture = Math.max(...measurements.map(row => row.bytes));

  useEffect(() => {
    if (!analytics) return;
    let mounted = true;
    let timer: number | undefined;
    async function checkBenchmark() {
      try {
        const status = await api<BenchmarkStatus>('lab/benchmark', undefined, workspace.token);
        if (!mounted) return;
        setBenchmarkRunning(status.state === 'running');
        if (status.state === 'running') {
          setSizes(status.sizes);
          setRepetitions(status.repetitions);
          timer = window.setTimeout(() => void checkBenchmark(), 1500);
        } else if (status.state === 'complete') {
          setMeasurements(status.results);
        } else if (status.state === 'failed') {
          setError('The benchmark failed on this server. Try again.');
        }
      } catch (failure) {
        if (!mounted) return;
        setBenchmarkRunning(false);
        setError(errorText(failure));
      }
    }
    void checkBenchmark();
    return () => { mounted = false; clearTimeout(timer); };
  }, [analytics, benchmarkRequest, workspace]);

  async function run(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (labBusy) return;
    setError(''); setBusy(true);
    try {
      if (analytics) {
        await api<BenchmarkStatus>('lab/benchmark', { sizes, repetitions, background: true }, workspace.token);
        setMeasurements([]);
        setBenchmarkRunning(true);
        setBenchmarkRequest(value => value + 1);
      } else setObserved(await api<Experiment>('lab/scenario', { scenario: mode }, workspace.token));
    } catch (failure) { setError(errorText(failure)); } finally { setBusy(false); }
  }
  function exportCsv() {
    const columns = ['algorithm', 'operation', 'bytes', 'protected_bytes', 'mean_ms', 'median_ms', 'stdev_ms', 'mib_s'] as const;
    const csv = [columns.join(','), ...measurements.map(row => columns.map(column => row[column]).join(','))].join('\n');
    downloadFile(new Blob([csv], { type: 'text/csv;charset=utf-8' }), 'secureconnect-crypto-measurements.csv');
  }
  return <main className="workspace-content"><section className="subpage"><header><h1>{analytics ? 'Crypto Analytics' : 'Security Lab'}</h1><p>Isolated experiments use synthetic data and separate keys.</p></header>
    <div className="cluster lab-navigation"><button className={`button ${analytics ? 'secondary' : 'primary'}`} onClick={() => navigate('/security-lab')}><FlaskConical size={17} /> Scenarios</button>
      <button className={`button ${analytics ? 'primary' : 'secondary'}`} onClick={() => navigate('/crypto-analytics')}><Activity size={17} /> Analytics</button></div>
    <form className="card fields" onSubmit={run}>{analytics ? <><h2>Benchmark on this server</h2><fieldset className="cluster sample-sizes" disabled={labBusy}><legend>Fixture sizes</legend>{samples.map((size, i) => <label className="check" key={size}><input type="checkbox" checked={sizes.includes(size)} onChange={event => setSizes(old => event.target.checked ? [...old, size] : old.filter(value => value !== size))} />{sampleLabels[i]}</label>)}</fieldset>
      <label className="field short-field">Repetitions<input type="number" min={2} max={5} value={repetitions} onChange={event => setRepetitions(Number(event.target.value))} disabled={labBusy} /></label>
      {benchmarkRunning && <p role="status">The benchmark is running on the server. Results will appear here when it finishes.</p>}</> :
      <label className="field">Scenario<select value={mode} onChange={event => { setMode(event.target.value); setObserved(null); }}>{modes.map(([key, label]) => <option value={key} key={key}>{label}</option>)}</select></label>}
      <Notice message={error} /><button className="button primary" disabled={labBusy || analytics && !sizes.length}>{labBusy ? 'Running experiment…' : analytics ? 'Run benchmark' : 'Run scenario'}</button>
    </form>
    {!analytics && <><div className={`lab-flow ${busy ? 'running' : ''}`}><div><UsersRound /><span>Employee A</span></div><i /><div><Network /><span>Test network</span></div><i /><div><UsersRound /><span>Employee B</span></div></div>
      {observed ? <section className="card fields"><div className="section-header"><h2>{observed.title}</h2><span className="status-label">{observed.status}</span></div><p>{observed.description}</p>
        <div className="form-grid"><div><h3>Original synthetic message</h3><p>{observed.message}</p></div><div><h3>Observed bytes</h3><code className="fixture">{observed.fixture}</code></div></div>
        {observed.nonce && <div><strong>Nonce</strong> <code>{observed.nonce}</code> <strong>Tag</strong> <code>{observed.tag}</code></div>}
        <h3>Event log · {observed.elapsed_ms.toFixed(2)} ms</h3><ol className="event-steps">{observed.events.map(item => <li key={item}>{item}</li>)}</ol></section> :
        <Empty title="Run a scenario to view actual results" icon={<LockKeyhole />} />}</>}
    {analytics && measurements.length > 0 && <section className="card fields"><div className="section-header"><h2>Measured performance</h2><button className="button secondary" onClick={exportCsv}><ArrowDownToLine size={16} /> Export CSV</button></div>
      <p>Timings describe this environment and implementation. They do not rank cryptographic security.</p>
      <div className="chart"><ResponsiveContainer width="100%" height={220}><LineChart data={measurements.filter(row => row.operation === 'Encrypt' && row.algorithm === 'AES-256-GCM')}><CartesianGrid strokeDasharray="3 3" /><XAxis dataKey="bytes" /><YAxis /><Tooltip /><Line name="Throughput · MiB/s" dataKey="mib_s" stroke="#059669" strokeWidth={2} /></LineChart></ResponsiveContainer></div>
      <div className="chart"><ResponsiveContainer width="100%" height={245}><BarChart data={measurements.filter(row => row.operation === 'Encrypt' && row.bytes === largestMeasuredFixture)}><CartesianGrid strokeDasharray="3 3" /><XAxis dataKey="algorithm" /><YAxis /><Tooltip /><Bar name="Mean latency · ms" dataKey="mean_ms" fill="#059669" /></BarChart></ResponsiveContainer></div>
      <div className="data-table"><table><thead><tr><th>Algorithm</th><th>Operation</th><th>Bytes</th><th>Protected bytes</th><th>Mean ms</th><th>Median ms</th><th>Deviation ms</th><th>MiB/s</th></tr></thead>
        <tbody>{measurements.map(row => <tr key={`${row.algorithm}:${row.operation}:${row.bytes}`}><td>{row.algorithm}</td><td>{row.operation}</td><td>{row.bytes}</td><td>{row.protected_bytes}</td><td>{row.mean_ms}</td><td>{row.median_ms}</td><td>{row.stdev_ms}</td><td>{row.mib_s}</td></tr>)}</tbody></table></div></section>}
  </section></main>;
}
