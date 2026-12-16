import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Activity, Building2, ChartNoAxesCombined, ClipboardList, FlaskConical, LayoutDashboard, LogOut, Mail, MessagesSquare, Settings, Shield, UsersRound } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Link, useSearchParams } from 'react-router-dom';
import { api, errorText, fullName, roleLabel, type Employee, type Workspace } from './session';
import { Avatar, downloadFile, Modal, Notice } from './ui';

const tabs = [
  ['overview', 'Overview', LayoutDashboard], ['employees', 'Employees', UsersRound],
  ['pending', 'Pending approvals', ClipboardList], ['invitations', 'Invitations', Mail],
  ['departments', 'Departments', Building2], ['groups', 'Groups & Channels', MessagesSquare],
  ['roles', 'Roles & Permissions', Shield], ['events', 'Security Events', Activity],
  ['audit', 'Audit Logs', ClipboardList], ['settings', 'Settings', Settings],
] as const;
const statusLabels: Record<string, string> = {
  active: 'Active', pending: 'Pending administrator approval', unverified: 'Pending email verification',
  disabled: 'Suspended', rejected: 'Rejected',
};
const roles = ['employee', 'admin', 'super_admin'] as const;
const date = (time?: number) => time ? new Date(time * 1000).toLocaleString() : '—';
const words = (text: string) => text.replaceAll('_', ' ');

interface AdminData {
  users: Member[]; departments: string[]; stats: Record<string, number>; company: string; invite_only: boolean;
  events: { id: number; created: number; event: string; actor?: string; subject?: string; severity: string; audit: boolean }[];
  activity: { day: number; events: number; registrations: number; connections: number }[];
  rooms: { id: string; title: string; kind: string; department?: string; announcement: boolean; archived: boolean; members: number }[];
  invitations: { email: string; expires: number; issuer: string }[];
}
type Action = Record<string, unknown> & { action: string };
type Member = Employee & { state: string };
type Change = (action: Action) => Promise<boolean>;

function exportCsv(name: string, headings: string[], rows: unknown[][]) {
  const quote = (value: unknown) => {
    const field = String(value ?? '');
    return '"' + (/^\s*[=+\-@]/.test(field) ? "'" : '') + field.replaceAll('"', '""') + '"';
  };
  downloadFile(new Blob([[headings, ...rows].map(row => row.map(quote).join(',')).join('\r\n')], { type: 'text/csv;charset=utf-8' }), name + '.csv');
}

export function Admin({ workspace, onSignOut }: { workspace: Workspace; onSignOut: () => void }) {
  const [params, setParams] = useSearchParams();
  const [data, setData] = useState<AdminData | null>(null);
  const [pending, setPending] = useState(0);
  const [error, setError] = useState('');
  const [status, setStatus] = useState('');
  const [invitation, setInvitation] = useState('');
  const person = workspace.snapshot().profile!;
  const superAdmin = person.role === 'super_admin';
  const refresh = useCallback(async () => {
    const next = await api<AdminData>('admin', undefined, workspace.token);
    setData(next);
    setPending(next.users.filter(user => user.state === 'pending').length);
  }, [workspace]);
  useEffect(() => {
    void refresh().catch(failure => setError(errorText(failure)));
    const poll = async () => {
      try { setPending((await api<{ pending: number }>('admin/summary', undefined, workspace.token)).pending); }
      catch { /* The session manager handles disconnects. */ }
    };
    const timer = window.setInterval(() => void poll(), 15000);
    return () => clearInterval(timer);
  }, [refresh, workspace]);
  const [tab, title] = tabs.find(([key]) => key === params.get('tab')) ?? tabs[0];
  useEffect(() => {
    if (tab === 'pending') void refresh().catch(failure => setError(errorText(failure)));
  }, [tab, refresh]);

  async function change(data: Action) {
    setError(''); setStatus(''); setInvitation('');
    try {
      const result = await api<{ sent?: boolean; code?: string; error?: string }>('admin/action', data, workspace.token);
      if (result.error) { setError(result.error); setInvitation(result.code || ''); }
      else setStatus(result.sent ? 'Invitation accepted by the mail server.' : 'Changes saved.');
      await refresh();
      return true;
    } catch (failure) { setError(errorText(failure)); return false; }
  }

  return <main className="workspace-content admin-layout">
    <aside className="admin-nav" aria-label="Administration">
      <div className="admin-identity"><Avatar person={person} /><div><strong>{fullName(person)}</strong><span className="admin-badge">{roleLabel(person.role)}</span></div></div>
      <nav>{tabs.map(([key, label, Icon], index) => <div key={key}>
        {index === 1 && <Link to="/chat"><MessagesSquare size={17} />Messenger</Link>}
        {key === 'settings' && <><Link to="/security-lab"><FlaskConical size={17} />Security Lab</Link><Link to="/crypto-analytics"><ChartNoAxesCombined size={17} />Crypto Analytics</Link></>}
        <button aria-current={tab === key ? 'page' : undefined} onClick={() => { setStatus(''); setError(''); setInvitation(''); setParams(key === 'overview' ? {} : { tab: key }); }}><Icon size={17} />{label}{key === 'pending' && pending > 0 && <span className="admin-count" aria-live="polite">{pending}</span>}</button>
      </div>)}</nav>
      <button className="admin-logout" onClick={onSignOut}><LogOut size={17} />Logout</button>
    </aside>
    <section className="subpage admin-content">
      <header className="admin-header"><div><p>Administration</p><h1>{title}</h1></div><button className="button secondary" onClick={() => void refresh().catch(failure => setError(errorText(failure)))}>Refresh</button></header>
      <Notice message={error} /><Notice message={status} success />
      {!data ? <p>Loading workspace…</p> : <>
        {tab === 'overview' && <Overview data={data} pending={pending} />}
        {(tab === 'employees' || tab === 'pending' || tab === 'roles') && <Members key={tab} data={data} change={change} person={person} pending={tab === 'pending'} rolePage={tab === 'roles'} />}
        {tab === 'invitations' && <><form className="card fields" onSubmit={event => submit(event, values => void change({ action: 'invite', email: values.get('email') }))}>
          <h2>Invite an employee</h2><label className="field">Email address<input required type="email" name="email" /></label><button className="button primary">Send invitation</button>
          {invitation && <label className="field">Invitation code to share privately<input readOnly value={invitation} /></label>}
        </form><section className="card fields"><h2>Current invitations</h2>
          {data.invitations.length ? <div className="admin-table"><table className="data-table"><thead><tr><th>Email</th><th>Expires</th></tr></thead><tbody>{data.invitations.map(item => <tr key={item.email}><td>{item.email}</td><td>{date(item.expires)}</td></tr>)}</tbody></table></div> : <p>No current invitations.</p>}
        </section></>}
        {tab === 'departments' && <Departments values={data.departments} change={change} />}
        {tab === 'groups' && <section className="card fields"><h2>Groups and channels</h2>
          <div className="cluster"><Link className="button secondary" to="/groups">Open groups</Link><Link className="button secondary" to="/departments">Create a channel</Link><Link className="button secondary" to="/departments?announcement=1">Company Announcements</Link></div>
          {data.rooms.length ? <div className="admin-table"><table className="data-table"><thead><tr>{['Name', 'Type', 'Department', 'Members', 'Status', 'Action'].map(label => <th key={label}>{label}</th>)}</tr></thead>
            <tbody>{data.rooms.map(room => <tr key={room.id}><td>{room.title}</td><td>{room.announcement ? 'Announcements' : room.kind}</td><td>{room.department || '—'}</td><td>{room.members}</td><td>{room.archived ? 'Archived' : 'Active'}</td>
              <td><button className="button secondary" onClick={() => { if (room.archived || window.confirm('Archive this conversation and stop new posts?')) void change({ action: 'room_archive', room: room.id, archived: !room.archived }); }}>{room.archived ? 'Restore' : 'Archive'}</button></td></tr>)}</tbody></table></div> : <p>No groups or channels have been created.</p>}
        </section>}
        {(tab === 'events' || tab === 'audit') && <Events key={tab} data={data} audit={tab === 'audit'} />}
        {tab === 'settings' && <section className="card fields"><h2>Organization</h2>
          {superAdmin ? <><form className="fields" onSubmit={event => submit(event, values => void change({ action: 'company', value: values.get('name') }))}>
            <label className="field">Organization name<input name="name" defaultValue={data.company} required /></label><button className="button primary">Save name</button>
          </form><form className="fields" onSubmit={event => submit(event, values => void change({ action: 'security_policy', invite_only: values.get('invite_only') === 'on' }))}>
            <label className="check"><input type="checkbox" name="invite_only" defaultChecked={data.invite_only} /> Require an invitation for new registrations</label>
            <button className="button secondary">Save registration policy</button></form></> : <p>{data.company} · {data.invite_only ? 'Invitation required' : 'Registration open with approval'}</p>}
          <Link to="/settings">Personal settings</Link>
        </section>}
      </>}
    </section>
  </main>;
}

function submit(event: FormEvent<HTMLFormElement>, handle: (values: FormData) => void) {
  event.preventDefault();
  handle(new FormData(event.currentTarget));
}

function Overview({ data, pending }: { data: AdminData; pending: number }) {
  const labels: Record<string, string> = { employees: 'Total employees', active: 'Active accounts', online: 'Connected users', pending: 'Pending registrations', disabled: 'Suspended accounts' };
  const activity = data.activity.slice().reverse().map(row => ({ ...row, date: new Date(row.day * 86400000).toISOString().slice(0, 10) }));
  return <><div className="stat-grid">{Object.entries(data.stats).map(([label, amount]) => <div className="card admin-stat" key={label}><span>{labels[label] || label}</span><strong>{amount.toLocaleString()}</strong></div>)}</div>
    {pending > 0 && <Link className="button secondary" to="/admin?tab=pending">Review {pending} pending {pending === 1 ? 'application' : 'applications'}</Link>}
    <section className="card fields"><h2>Recent service activity</h2>{activity.length ?
      <div className="admin-activity"><ResponsiveContainer width="100%" height="100%"><BarChart data={activity}><CartesianGrid strokeDasharray="3 3" vertical={false} />
        <XAxis dataKey="date" /><YAxis allowDecimals={false} /><Tooltip /><Legend />
        <Bar dataKey="events" name="Security events" fill="#059669" radius={[4, 4, 0, 0]} /><Bar dataKey="registrations" name="Registrations" fill="#0284c7" radius={[4, 4, 0, 0]} />
        <Bar dataKey="connections" name="Sign-ins" fill="#64748b" radius={[4, 4, 0, 0]} />
      </BarChart></ResponsiveContainer></div> : <p>No recorded activity.</p>}</section></>;
}

function Members({ data, change, person, pending, rolePage }: { data: AdminData; change: Change; person: Employee; pending: boolean; rolePage: boolean }) {
  const [search, setSearch] = useState('');
  const [department, setDepartment] = useState('');
  const [role, setRole] = useState('');
  const [status, setStatus] = useState('');
  const [profile, setProfile] = useState('');
  const [deleting, setDeleting] = useState<Member>();
  const [confirmation, setConfirmation] = useState('');
  const [confirmError, setConfirmError] = useState('');
  const employee = data.users.find(user => user.name === profile);
  const manager = person.role === 'super_admin';
  const headings = ['Full name', 'Email address', 'Department', 'Job title', 'Role', 'Status', 'Email verification', 'Registered', 'Last sign-in'];
  const fields = (user: Member) => [fullName(user), user.email, user.department || '', user.title, roleLabel(user.role), statusLabels[user.state] || user.state, user.verified ? 'Verified' : 'Pending', date(user.created), date(user.last_sign_in)];
  const rows = data.users.filter(user => (!pending || ['pending', 'unverified'].includes(user.state))
    && (!department || department === user.department) && (!status || status === user.state) && (!role || role === user.role)
    && [fullName(user), user.email, user.title].some(value => value.toLowerCase().includes(search.trim().toLowerCase())));
  function act(user: Member, action: string) {
    if (!action) return;
    if (action === 'delete') { setConfirmation(''); setConfirmError(''); setDeleting(user); return; }
    if (['reject', 'disable', 'revoke_sessions'].includes(action) && !window.confirm('Confirm this action for ' + user.email + '?')) return;
    void change({ action, name: user.name });
  }
  return <section className="card fields">
    {rolePage && <p>Super Admins manage roles and organization policies. Administrators manage employees, groups, and security supervision. Employees use the messenger and their personal settings.</p>}
    <div className="admin-filters">
      <label className="field">Search<input type="search" value={search} onChange={event => setSearch(event.target.value)} placeholder="Name, email or job title" /></label>
      <label className="field">Department<select value={department} onChange={event => setDepartment(event.target.value)}><option value="">All departments</option>{data.departments.map(item => <option key={item}>{item}</option>)}</select></label>
      <label className="field">Role<select value={role} onChange={event => setRole(event.target.value)}><option value="">All roles</option>{roles.map(item => <option key={item} value={item}>{roleLabel(item)}</option>)}</select></label>
      <label className="field">Status<select value={status} onChange={event => setStatus(event.target.value)}><option value="">All statuses</option>{Object.entries(statusLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label>
      <button className="button secondary" onClick={() => exportCsv('secureconnect-employees', headings, rows.map(fields))}>Export CSV</button>
    </div>
    {rows.length ? <div className="admin-table"><table className="data-table"><thead><tr>{[...headings, 'Actions'].map(label => <th key={label}>{label}</th>)}</tr></thead>
      <tbody>{rows.map(user => <tr key={user.name}><td><button className="admin-person" onClick={() => setProfile(user.name)}><Avatar person={user} size="small" />{fullName(user)}</button></td>
        {fields(user).slice(1).map((field, index) => <td key={index}>{field || '—'}</td>)}
        <td>{user.name !== person.name && (manager || user.role === 'employee') && <select aria-label={'Actions for ' + user.email} value="" onChange={event => act(user, event.target.value)}>
          <option value="">Choose action</option>
          {user.state === 'pending' && <option value="approve">Approve</option>}
          {['pending', 'unverified'].includes(user.state) && <option value="reject">Reject</option>}
          {user.state === 'active' && <><option value="disable">Suspend</option><option value="revoke_sessions">Revoke sessions</option></>}
          {['disabled', 'rejected'].includes(user.state) && <option value="enable">Reactivate</option>}
          <option value="delete">Delete account</option>
        </select>}</td></tr>)}</tbody></table></div> : <p>No employees match these filters.</p>}
    {employee && <Modal title={fullName(employee)} onClose={() => setProfile('')}>
      <div className="fields"><Avatar person={employee} size="large" /><dl className="admin-details">{headings.slice(1).map((heading, index) => <div key={heading}><dt>{heading}</dt><dd>{fields(employee)[index + 1] || '—'}</dd></div>)}</dl>
        {(manager || employee.role === 'employee') && <label className="field">Assign department<select value={employee.department || ''} onChange={event => void change({ action: 'assign', name: employee.name, value: event.target.value })}><option value="">Unassigned</option>{data.departments.map(item => <option key={item}>{item}</option>)}</select></label>}
        {manager && employee.name !== person.name && employee.state === 'active' && <label className="field">Change role<select value={employee.role} onChange={event => { const role = event.target.value; if (window.confirm('Change this role and revoke existing sessions?')) void change({ action: 'set_role', name: employee.name, role }); }}>{roles.map(item => <option key={item} value={item}>{roleLabel(item)}</option>)}</select></label>}
      </div>
    </Modal>}
    {deleting && <Modal title="Delete account" onClose={() => setDeleting(undefined)}>
      <form className="fields" onSubmit={event => submit(event, () => void change({ action: 'delete', name: deleting.name, confirmation }).then(ok => { if (ok) setDeleting(undefined); else setConfirmError('The account could not be deleted. Refresh the dashboard and try again.'); }))}>
        <p>Personal profile details and sign-in access will be removed. Previously delivered encrypted messages remain in their conversations.</p>
        <label className="field">Type {deleting.email} to confirm<input value={confirmation} onChange={event => setConfirmation(event.target.value)} autoComplete="off" /></label>
        <Notice message={confirmError} /><button className="button primary" disabled={confirmation !== deleting.email}>Delete account</button>
      </form>
    </Modal>}
  </section>;
}

function Departments({ values, change }: { values: string[]; change: Change }) {
  return <><form className="card fields" onSubmit={event => { const form = event.currentTarget; submit(event, fields => void change({ action: 'department_add', value: fields.get('name') }).then(ok => { if (ok) form.reset(); })); }}>
    <h2>Add a department</h2><label className="field">Name<input name="name" required /></label><button className="button primary">Add department</button>
    </form><section className="card fields"><h2>Manage departments</h2>
      {values.map(value => <form className="admin-edit-row" key={value} onSubmit={event => submit(event, fields => void change({ action: 'department_rename', value, replacement: fields.get('replacement') }))}>
        <input aria-label={value + ' name'} name="replacement" defaultValue={value} required /><button className="button secondary">Rename</button>
        <button type="button" className="button secondary" onClick={() => { if (window.confirm('Remove ' + value + ' from the organization?')) void change({ action: 'department_remove', value }); }}>Remove</button>
      </form>)}
    </section></>;
}

function Events({ data, audit }: { data: AdminData; audit: boolean }) {
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState('');
  const events = data.events.filter(event => !audit || event.audit);
  const people = new Map(data.users.map(user => [user.name, user.email]));
  const rows = events.filter(event => (!severity || event.severity === severity) &&
    [event.event, event.actor, event.subject, people.get(event.actor || ''), people.get(event.subject || '')].some(value => value?.toLowerCase().includes(query.toLowerCase())));
  const headings = ['Date and time', 'Event type', 'Actor', 'Affected user or resource', 'Severity', 'Description', 'Status'];
  const fields = (event: AdminData['events'][number]) => {
    const blocked = ['authentication_failed', 'admin_mfa_failed', 'access_denied'].includes(event.event);
    const description = event.audit ? 'Administrative operation recorded' : blocked ? 'Authentication or authorization rejected' : 'Service event recorded';
    return [date(event.created), words(event.event), people.get(event.actor || '') || event.actor || '—', people.get(event.subject || '') || event.subject || '—', event.severity, description, blocked ? 'Denied' : 'Recorded'];
  };
  return <section className="card fields"><div className="admin-filters">
    <label className="field">Search events<input type="search" value={query} onChange={event => setQuery(event.target.value)} /></label>
    <label className="field">Severity<select value={severity} onChange={event => setSeverity(event.target.value)}><option value="">All levels</option><option value="warning">Warning</option><option value="info">Info</option></select></label>
    <button className="button secondary" onClick={() => exportCsv(audit ? 'secureconnect-audit' : 'secureconnect-security-events', headings, rows.map(fields))}>Export CSV</button></div>
    {rows.length ? <div className="admin-table"><table className="data-table"><thead><tr>{headings.map(heading => <th key={heading}>{heading}</th>)}</tr></thead>
      <tbody>{rows.map(event => <tr key={event.id}>{fields(event).map((field, i) => <td key={i}>{field}</td>)}</tr>)}</tbody></table></div> : <p>No events match these filters.</p>}
    <p>Showing results from the latest 500 service events.</p>
  </section>;
}
