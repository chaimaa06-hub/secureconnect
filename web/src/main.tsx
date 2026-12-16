import { lazy, Suspense, useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter, Navigate, Route, Routes, useNavigate } from 'react-router-dom';
import { CheckEmail, Forgot, RecoverBrowser, Register, SignIn, Welcome, type Enrollment } from './auth';
import { Chats, Shell } from './chat';
import { administrator, api, type Workspace } from './session';
import { AdminMfa } from './admin-mfa';
import { Brand, Notice } from './ui';
import './style.css';

const Profile = lazy(() => import('./workspace-pages').then(module => ({ default: module.Profile })));
const Settings = lazy(() => import('./workspace-pages').then(module => ({ default: module.Settings })));
const Admin = lazy(() => import('./admin').then(module => ({ default: module.Admin })));
const SecurityLab = lazy(() => import('./workspace-pages').then(module => ({ default: module.SecurityLab })));

function App() {
  const [workspace, setWorkspace] = useState<Workspace | null>(null);
  const [enrollment, setEnrollment] = useState<Enrollment | null>(null);
  const [dark, setDark] = useState(() => localStorage.getItem('secureconnect.theme') === 'dark');
  useEffect(() => { document.documentElement.dataset.theme = dark ? 'dark' : 'light'; localStorage.setItem('secureconnect.theme', dark ? 'dark' : 'light'); }, [dark]);
  return <Routes>
    <Route path="/" element={workspace ? <Navigate to="/chat" replace /> : <Welcome />} />
    <Route path="/login" element={<SignIn onSession={setWorkspace} onEnrollment={setEnrollment} />} />
    <Route path="/register" element={<Register onEnrollment={setEnrollment} />} />
    <Route path="/check-email" element={<CheckEmail initial={enrollment} onUpdate={setEnrollment} />} />
    <Route path="/forgot-password" element={<Forgot />} />
    <Route path="/recover-browser" element={<RecoverBrowser />} />
    <Route path="/*" element={workspace ? <Authed workspace={workspace} dark={dark} setDark={setDark} clear={() => setWorkspace(null)} /> : <Navigate to="/login" replace />} />
  </Routes>;
}

function Authed({ workspace, dark, setDark, clear }: { workspace: Workspace; dark: boolean; setDark: (value: boolean) => void; clear: () => void }) {
  const state = useSyncExternalStore(workspace.subscribe, workspace.snapshot);
  const navigate = useNavigate();
  const latest = useRef<number | null>(null);
  const [pending, setPending] = useState(0);
  const adminToken = administrator(state.profile) && !state.profile?.mfa_pending ? workspace.token : '';
  useEffect(() => {
    if (!adminToken) return;
    let active = true;
    async function refresh() {
      try {
        const result = await api<{ pending: number }>('admin/summary', undefined, adminToken);
        if (active) setPending(result.pending);
      } catch { /* Authentication and reconnection are handled by the workspace. */ }
    }
    void refresh();
    const timer = window.setInterval(() => void refresh(), 15000);
    return () => { active = false; clearInterval(timer); };
  }, [adminToken]);
  useEffect(() => {
    const last = state.messages.findLast(item => !item.mine);
    if (!last) return;
    if (latest.current !== null && last.seq > latest.current && !state.preferences[last.peer]?.muted && localStorage.getItem('secureconnect.sounds') === 'true') {
      try {
        const audio = new AudioContext();
        const oscillator = audio.createOscillator(), gain = audio.createGain();
        oscillator.frequency.value = 520; gain.gain.value = .06;
        oscillator.connect(gain); gain.connect(audio.destination); oscillator.start(); oscillator.stop(audio.currentTime + .12);
        oscillator.onended = () => { void audio.close(); };
      } catch { /* Some browser profiles restrict audio until interaction. */ }
    }
    latest.current = last.seq;
  }, [state.messages, state.preferences]);
  function signOut() { void workspace.signOut().catch(() => {}); clear(); navigate('/login', { replace: true }); }
  if (state.status === 'closed' || !state.profile) return <div className="auth-page"><header><Brand /></header><main className="auth-card">
    <h1>{state.status === 'closed' ? 'Session ended' : 'Opening your workspace'}</h1><Notice message={state.problem} />
    <button className="button primary" onClick={signOut}>Return to sign in</button></main></div>;
  const person = state.profile;
  if (person.mfa_pending) return <AdminMfa workspace={workspace} onSignOut={signOut} />;
  const isAdmin = administrator(person);
  return <Shell profile={person} pending={pending}><Suspense fallback={<main className="workspace-content subpage"><p>Loading workspace…</p></main>}><Routes>
    {['chat', 'contacts', 'groups', 'departments', 'files', 'notifications'].map(route => <Route key={route} path={route} element={<Chats workspace={workspace} state={state} />} />)}
    <Route path="profile" element={<Profile person={person} workspace={workspace} onSignOut={signOut} />} />
    <Route path="settings" element={<Settings workspace={workspace} dark={dark} setDark={setDark} onSignOut={signOut} />} />
    <Route path="admin" element={isAdmin ? <Admin workspace={workspace} onSignOut={signOut} /> : <Navigate to="/chat" replace />} />
    <Route path="security-lab" element={isAdmin ? <SecurityLab workspace={workspace} /> : <Navigate to="/chat" replace />} />
    <Route path="crypto-analytics" element={isAdmin ? <SecurityLab workspace={workspace} analytics /> : <Navigate to="/chat" replace />} />
    <Route path="*" element={<Navigate to="/chat" replace />} />
  </Routes></Suspense></Shell>;
}

createRoot(document.getElementById('root')!).render(<BrowserRouter><App /></BrowserRouter>);
