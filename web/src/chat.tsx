import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { ArrowLeft, Bell, Building2, Check, CheckCheck, ChevronDown, CirclePlus, Ellipsis, File, FolderClosed, Image as ImageIcon,
  LockKeyhole, MessageCircle, Mic, Paperclip, Search, Send, Shield, Smile, Square, UserRound, UsersRound, Video, X, Settings as SettingsIcon, FlaskConical } from 'lucide-react';
import { Link, NavLink, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { identifier, MAX_FILE, supportedFile } from './crypto';
import type { Attachment, Content } from './crypto';
import { administrator, api, errorText, fullName, type Contact, type Employee, type Message, type Room, type Workspace } from './session';
import { Avatar, Brand, downloadFile, Empty, Modal, Notice } from './ui';
import { useVoiceRecorder } from './voice';

type State = Workspace['state'];
type Conversation = { name: string; title: string; person?: Contact; room?: Room; last?: Message; unread: number };
const emojis = ['👍', '❤️', '😂', '🎉', '👀', '😊', '✅', '🙏', '🚀', '🙌'];
const dates = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' });
const weekdays = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' });
function time(value: string) { const instant = new Date(value); return Number.isNaN(instant.getTime()) ? '' : dates.format(instant); }
function day(value: string) { const instant = new Date(value); return Number.isNaN(instant.getTime()) ? '' : weekdays.format(instant); }
function preview(message?: Message) {
  if (!message) return '';
  if (message.deleted) return 'Message deleted';
  return message.content.kind === 'file' ? message.content.name : message.content.kind === 'text' ? message.content.text : '';
}

export function Shell({ profile, pending, children }: { profile: Employee; pending: number; children: ReactNode }) {
  const links = [
    ['/chat', 'Chats', MessageCircle], ['/contacts', 'Contacts', UsersRound], ['/groups', 'Groups', CirclePlus],
    ['/departments', 'Departments', Building2], ['/files', 'Shared files', FolderClosed], ['/notifications', 'Notifications', Bell],
  ] as const;
  return <div className="workspace"><nav className="rail" aria-label="Workspace">
    <Brand compact />
    <div className="rail-links">{links.map(([path, title, Icon]) => <NavLink className="rail-link" key={path} to={path} title={title}><Icon size={20} /><span>{title}</span></NavLink>)}</div>
    <div className="rail-links rail-bottom">
      {administrator(profile) && <><NavLink className="rail-link" to="/admin" title="Administration" aria-label="Admin"><Shield size={20} /><span>Admin</span>{pending > 0 && <span className="rail-pending" role="status" aria-label={pending + ' pending approvals'}>{pending}</span>}</NavLink>
        <NavLink className="rail-link" to="/security-lab" title="Security Lab"><FlaskConical size={20} /><span>Lab</span></NavLink></>}
      <NavLink className="rail-link" to="/settings" title="Settings"><SettingsIcon size={20} /><span>Settings</span></NavLink>
      <NavLink className="rail-link rail-account" to="/profile" title="Profile"><Avatar person={profile} size="small" /><span>Profile</span></NavLink>
    </div>
  </nav>{children}</div>;
}

function listConversations(state: State, own: string) {
  const summaries = new Map<string, { last: Message; unread: number }>();
  for (const message of state.messages) {
    const previous = summaries.get(message.peer);
    const unread = !message.mine && message.seq > (state.preferences[message.peer]?.readAt || 0) ? 1 : 0;
    summaries.set(message.peer, { last: message, unread: (previous?.unread || 0) + unread });
  }
  const result: Conversation[] = [
    ...state.contacts.filter(contact => contact.name !== own).map(contact => ({ name: contact.name, title: fullName(contact), person: contact,
      last: summaries.get(contact.name)?.last, unread: Math.max(Number(Boolean(state.preferences[contact.name]?.unread)), summaries.get(contact.name)?.unread || 0) })),
    ...state.rooms.map(room => ({ name: room.manifest.id, title: room.manifest.title, room,
      last: summaries.get(room.manifest.id)?.last, unread: Math.max(Number(Boolean(state.preferences[room.manifest.id]?.unread)), summaries.get(room.manifest.id)?.unread || 0) })),
  ];
  return result.sort((a, b) => Number(Boolean(state.preferences[b.name]?.pinned)) - Number(Boolean(state.preferences[a.name]?.pinned)) ||
    (b.last?.seq || 0) - (a.last?.seq || 0) || a.title.localeCompare(b.title));
}

type Mode = 'chat' | 'contacts' | 'groups' | 'departments' | 'files' | 'notifications';
const modes: Record<Mode, string> = { chat: 'Chats', contacts: 'Contacts', groups: 'Groups', departments: 'Departments', files: 'Shared files', notifications: 'Notifications' };

export function Chats({ workspace, state }: { workspace: Workspace; state: State }) {
  const location = useLocation(), navigate = useNavigate();
  const [params] = useSearchParams();
  const mode = (location.pathname.slice(1) || 'chat') as Mode;
  const peer = params.get('peer') || '';
  const [filter, setFilter] = useState('All');
  const [query, setQuery] = useState('');
  const [roomEditor, setRoomEditor] = useState<Room | true | null>(null);
  const announcement = mode === 'departments' && params.get('announcement') === '1' && administrator(state.profile);
  useEffect(() => { if (announcement) setRoomEditor(true); }, [announcement]);
  const list = useMemo(() => listConversations(state, workspace.name), [state, workspace.name]);
  const current = mode === 'chat' ? list.find(candidate => candidate.name === peer) : undefined;
  useEffect(() => { workspace.view(current?.name || ''); return () => workspace.view(''); }, [current?.name, workspace]);
  const matches = (value: Conversation) => [value.title, value.person?.email, value.person?.department, value.person?.title, value.room?.manifest.description]
    .some(field => field?.toLowerCase().includes(query.trim().toLowerCase()));
  const entries = list.filter(item => matches(item) && (
    mode === 'chat' ? (filter === 'Archived' ? state.preferences[item.name]?.archived : !state.preferences[item.name]?.archived) &&
      (filter !== 'Unread' || item.unread > 0) && (filter !== 'Groups' || item.room)
      : mode === 'contacts' ? item.person : mode === 'groups' ? item.room?.manifest.kind === 'group'
      : mode === 'departments' ? item.room?.manifest.kind === 'channel' : false));
  const open = (id: string) => navigate(`/chat?peer=${encodeURIComponent(id)}`);

  return <div className={`workspace-main ${current ? 'conversation-open' : ''}`}>
    <aside className="inbox">
      <div className="inbox-heading"><h1>{modes[mode]}</h1><button className="icon" title="New conversation" aria-label="New conversation" onClick={() => navigate('/contacts')}><MessageCircle size={21} /></button></div>
      <label className="search"><Search size={17} /><input aria-label="Search colleagues or chats" value={query} placeholder="Search colleagues or chats" onChange={event => setQuery(event.target.value)} /></label>
      <div className="inbox-tools">{mode === 'chat' && <div className="filters">{['All', 'Unread', 'Groups', 'Archived'].map(value => <button key={value}
        className={filter === value ? 'selected' : ''} onClick={() => setFilter(value)}>{value}</button>)}</div>}
        <button className="inbox-add" onClick={() => setRoomEditor(true)}><CirclePlus size={16} /> New group</button></div>
      <div className="inbox-list">
        {entries.map(item => <button key={item.name} className={`conversation-row ${item.name === current?.name ? 'active' : ''}`} onClick={() => open(item.name)}>
          <span className="avatar-wrap"><Avatar person={item.person} name={item.title} />{item.person?.online && <i aria-label="Online" />}</span>
          <span className="row-text"><strong>{item.title}</strong><small>{preview(item.last) || (item.person ? [item.person.title, item.person.department].filter(Boolean).join(' · ') || 'Start a conversation' : `${item.room?.manifest.members.length || 0} members`)}</small></span>
          <span className="row-info">{item.last && <small>{time(item.last.created)}</small>}{item.unread > 0 && !state.preferences[item.name]?.muted && <span className="unread">{item.unread}</span>}
            {state.preferences[item.name]?.pinned && <span className="pin-mark" title="Pinned">•</span>}</span>
        </button>)}
        {!entries.length && !['files', 'notifications'].includes(mode) && <p className="inbox-empty">{query ? 'No matches.' : mode === 'departments' ? 'No channels available.' : 'Nothing to show here yet.'}</p>}
      </div>
      <footer className="connection"><span data-online={state.status === 'online'} />{state.status === 'online' ? 'Connected' : state.status === 'closed' ? 'Signed out' : 'Reconnecting…'}
        <LockKeyhole size={14} /></footer>
    </aside>
    {current ? <ConversationView key={current.name} item={current} workspace={workspace} state={state} editRoom={setRoomEditor} /> :
      <main className={`workspace-content ${mode === 'chat' ? 'chat-empty' : ''}`}>
        {mode === 'contacts' && <section className="subpage"><header><h1>Employee directory</h1><p>Find a colleague and start a private conversation.</p></header>
          <div className="directory-grid">{entries.map(item => <article className="card employee-card" key={item.name}><Avatar person={item.person} size="large" /><h2>{item.title}</h2>
            <p>{[item.person?.title, item.person?.department].filter(Boolean).join(' · ')}</p><small>{item.person?.email}</small>
            <button className="button secondary" onClick={() => open(item.name)}><MessageCircle size={16} /> Message</button></article>)}</div>
          {!entries.length && <Empty title="No colleagues found" detail="Approved members of your workspace appear here." icon={<UsersRound />} />}</section>}
        {(mode === 'groups' || mode === 'departments') && <section className="subpage"><header><h1>{mode === 'groups' ? 'Working groups' : 'Department channels'}</h1></header>
          <div className="directory-grid">{entries.map(item => <article key={item.name} className="card employee-card"><Avatar name={item.title} size="large" /><h2>{item.title}</h2>
            <p>{item.room?.manifest.description || `${item.room?.manifest.members.length} members`}</p><button className="button secondary" onClick={() => open(item.name)}>Open conversation</button></article>)}</div>
          {!entries.length && <Empty title={mode === 'groups' ? 'No working groups yet' : 'No department channels yet'} icon={<UsersRound />} />}
          {mode === 'departments' && administrator(state.profile) && <button className="button primary" onClick={() => setRoomEditor(true)}>Create a channel</button>}</section>}
        {mode === 'files' && <section className="subpage"><header><h1>Shared files</h1><p>Files from your verified conversations.</p></header>
          <div className="file-library">{state.messages.filter(message => message.content.kind === 'file' && !message.deleted).map(message => <FileCard key={message.id} workspace={workspace} data={message.content as Attachment} />)}</div>
          {!state.messages.some(message => message.content.kind === 'file' && !message.deleted) && <Empty title="No shared files yet" icon={<FolderClosed />} />}</section>}
        {mode === 'notifications' && <section className="subpage"><header><h1>Notifications</h1><p>Unread conversations that are not muted.</p></header>
          <div className="file-library">{list.filter(item => item.unread && !state.preferences[item.name]?.muted).map(item => <button className="card directory-row" key={item.name} onClick={() => open(item.name)}><Avatar person={item.person} name={item.title} /><strong>{item.title}</strong><span>{item.unread} unread</span></button>)}</div>
          {!list.some(item => item.unread && !state.preferences[item.name]?.muted) && <Empty title="You’re all caught up" icon={<Bell />} />}</section>}
        {mode === 'chat' && <><Empty title="Start a conversation" detail="Pick a colleague or group to open a secure conversation." icon={<MessageCircle />} /><Link className="button secondary" to="/contacts"><UsersRound size={17} /> Find a colleague</Link></>}
      </main>}
    {roomEditor && <Modal title={roomEditor === true ? 'New conversation group' : 'Edit group membership'} onClose={() => setRoomEditor(null)}>
      <RoomEditor workspace={workspace} state={state} channel={mode === 'departments'} announcement={Boolean(announcement)} prior={roomEditor === true ? undefined : roomEditor}
        onDone={id => { setRoomEditor(null); open(id); }} />
    </Modal>}
  </div>;
}

function ConversationView({ item, workspace, state, editRoom }: { item: Conversation; workspace: Workspace; state: State; editRoom: (room: Room) => void }) {
  const navigate = useNavigate();
  const [draft, setDraft] = useState('');
  const [warning, setWarning] = useState('');
  const [sending, setSending] = useState(false);
  const [find, setFind] = useState(false);
  const [query, setQuery] = useState('');
  const [reply, setReply] = useState<Message | null>(null);
  const [editing, setEditing] = useState<Message | null>(null);
  const [forward, setForward] = useState<Message | null>(null);
  const [attached, setAttached] = useState<File[]>([]);
  const [transfer, setTransfer] = useState<{ name: string; bytes: number; size: number } | null>(null);
  const files = useRef<HTMLInputElement>(null);
  const abort = useRef<AbortController | null>(null);
  const selection = useRef<HTMLTextAreaElement>(null);
  const end = useRef<HTMLDivElement>(null);
  const menu = useRef<HTMLDetailsElement>(null);
  const verified = item.person ? item.person.trust === 'trusted' : Boolean(item.room?.verified);
  const groupReady = !item.room || !item.room.frozen && item.room.manifest.members.every(member => member.name === workspace.name || state.contacts.some(contact => contact.name === member.name && contact.trust === 'trusted'));
  const mayPost = !item.room?.manifest.announcement || administrator(state.profile);
  const canSend = verified && groupReady && mayPost;
  const voice = useVoiceRecorder(canSend && !sending, file => add([file]), setWarning);
  const capturingVoice = voice.phase !== 'idle';
  const messages = state.messages.filter(message => message.peer === item.name);
  const visible = messages.filter(message => !query || preview(message).toLowerCase().includes(query.toLowerCase()));
  const last = messages.at(-1)?.id;
  useEffect(() => { end.current?.scrollIntoView({ block: 'end' }); }, [last]);
  useEffect(() => () => abort.current?.abort(), []);

  async function send() {
    if (!canSend || sending || capturingVoice || (!draft.trim() && !attached.length)) return;
    setSending(true); setWarning('');
    const operation = new AbortController();
    abort.current = operation;
    try {
      if (draft.trim()) {
        await workspace.send(item.name, editing ? { kind: 'edit', target: editing.id, text: draft.trim() } :
          { kind: 'text', text: draft.trim(), ...(reply ? { reply: reply.id } : {}) });
        setDraft(''); setReply(null); setEditing(null);
      }
      for (const file of attached) {
        setTransfer({ name: file.name, bytes: 0, size: file.size });
        await workspace.upload(item.name, file, bytes => setTransfer({ name: file.name, bytes, size: file.size }), operation.signal);
        setAttached(list => list.filter(entry => entry !== file));
      }
    } catch (failure) { setWarning(errorText(failure)); } finally { setSending(false); setTransfer(null); abort.current = null; selection.current?.focus(); }
  }

  function add(files: File[]) {
    if (!canSend || sending) return;
    const usable = files.filter(file => supportedFile(file.name) && file.size > 0 && file.size <= MAX_FILE);
    setAttached(prev => [...prev, ...usable].slice(0, 8));
    if (usable.length !== files.length) setWarning('Some files exceed 50 MiB or have an unsupported file type.');
  }

  function pick(accept = '') {
    if (!files.current) return;
    files.current.accept = accept;
    files.current.click();
  }

  const short = item.person?.online ? 'Online' : item.person?.last_seen ? `Last seen ${day(new Date(item.person.last_seen * 1000).toISOString())}` : 'Offline';
  let previous = '';
  return <main className="conversation" onDragOver={event => { if (canSend && !capturingVoice) event.preventDefault(); }}
    onDrop={event => { event.preventDefault(); if (!capturingVoice) add(Array.from(event.dataTransfer.files)); }}>
    <header className="chat-header"><button className="icon mobile-back" aria-label="Back to conversations" onClick={() => navigate('/chat')}><ArrowLeft size={20} /></button>
      <Avatar person={item.person} name={item.title} /><div className="chat-identity"><h2>{item.title}</h2>
        <span>{item.person ? [state.typing === item.name ? 'Typing…' : short, item.person.title || item.person.department].filter(Boolean).join(' · ') : `${item.room?.manifest.members.length} members`}</span></div>
      {verified && <span className="encryption-label"><LockKeyhole size={14} /> End-to-end encrypted</span>}
      <button className="icon" aria-label="Search in conversation" onClick={() => { setFind(!find); if (find) setQuery(''); }}><Search size={21} /></button>
      <details className="menu" ref={menu}><summary className="icon" aria-label="Conversation options"><Ellipsis size={23} /></summary><div className="menu-panel">
        <button onClick={() => { void workspace.preferences(item.name, { pinned: !state.preferences[item.name]?.pinned }); if (menu.current) menu.current.open = false; }}>{state.preferences[item.name]?.pinned ? 'Unpin' : 'Pin conversation'}</button>
        <button onClick={() => { void workspace.preferences(item.name, { muted: !state.preferences[item.name]?.muted }); if (menu.current) menu.current.open = false; }}>{state.preferences[item.name]?.muted ? 'Unmute' : 'Mute conversation'}</button>
        <button onClick={() => { void workspace.preferences(item.name, { unread: true }); navigate('/chat'); }}>Mark as unread</button>
        <button onClick={() => { void workspace.preferences(item.name, { archived: !state.preferences[item.name]?.archived }); navigate('/chat'); }}>{state.preferences[item.name]?.archived ? 'Unarchive' : 'Archive'}</button>
        {item.room?.manifest.owner === workspace.name && <button onClick={() => editRoom(item.room!)}>Edit group membership</button>}
        {item.room && item.room.manifest.owner !== workspace.name && <button onClick={() => workspace.request('room_leave', { room: item.name }).then(() => navigate('/groups')).catch(failure => setWarning(errorText(failure)))}>Leave group</button>}
      </div></details>
    </header>
    {find && <div className="chat-search"><label className="search"><Search size={16} /><input autoFocus placeholder="Search in conversation" value={query} onChange={event => setQuery(event.target.value)} /></label></div>}
    <div className="message-scroll" aria-label="Message history" role="log">
      {!visible.length && <Empty title={query ? 'No messages match this search' : 'No messages yet'}
        detail={!query && canSend ? 'Send a message to start this conversation.' : undefined} />}
      {visible.map(message => {
        const groupDay = day(message.created), separator = previous !== groupDay;
        previous = groupDay;
        return <div key={message.id}>
          {separator && <div className="date-divider"><span>{groupDay}</span></div>}
          <div className={`message-row ${message.mine ? 'mine' : 'theirs'}`}>
            {!message.mine && item.room && <Avatar person={state.contacts.find(person => person.name === message.sender)} size="small" />}
            <div className="message-bubble">
              {!message.mine && item.room && <strong className="sender">{state.contacts.find(person => person.name === message.sender)?.first || 'Group member'}</strong>}
              {message.deleted ? <i>Message deleted</i> : message.content.kind === 'file' ? <FileCard data={message.content} workspace={workspace} /> : message.content.kind === 'text' && <>
                {message.content.forwarded && <small className="forwarded">Forwarded</small>}
                {message.content.reply && <blockquote>{preview(messages.find(row => row.id === (message.content as { reply?: string }).reply)) || 'Original message'}</blockquote>}
                <p>{message.content.text}</p></>}
              <span className="bubble-meta">{message.edited ? 'Edited · ' : ''}{time(message.created)}{message.mine && !message.deleted && (message.read ? <CheckCheck size={15} aria-label="Read" /> : <Check size={15} aria-label="Relayed" />)}</span>
              {!message.deleted && Object.keys(message.reactions).length > 0 && <span className="bubble-reactions">{Object.values(message.reactions).join(' ')}</span>}
            </div>
            {!message.deleted && <details className="menu message-menu"><summary className="icon" aria-label="Message actions"><Ellipsis size={19} /></summary><div className="menu-panel">
              {message.content.kind === 'text' && <><button onClick={() => { setReply(message); selection.current?.focus(); }}>Reply</button>
                <button onClick={() => void navigator.clipboard.writeText(preview(message)).catch(failure => setWarning(errorText(failure)))}>Copy</button><button onClick={() => setForward(message)}>Forward</button>
                {message.mine && <button onClick={() => { setEditing(message); setDraft(preview(message)); selection.current?.focus(); }}>Edit</button>}</>}
              {message.mine && <button onClick={() => void workspace.send(item.name, { kind: 'delete', target: message.id }).catch(failure => setWarning(errorText(failure)))}>Delete for everyone</button>}
              <div className="emoji-menu">{emojis.slice(0, 5).map(emoji => <button key={emoji} aria-label={`React ${emoji}`} onClick={() => void workspace.send(item.name, { kind: 'react', target: message.id, emoji }).catch(failure => setWarning(errorText(failure)))}>{emoji}</button>)}</div>
            </div></details>}
          </div>
        </div>;
      })}
      {state.pending.filter(entry => entry.peer === item.name).map(entry => <div key={entry.id} className="queue-message">
        {entry.failure ? <><span>{entry.failure}</span><button onClick={() => void workspace.retry(entry.id)}>Retry</button><button onClick={() => void workspace.retry(entry.id, true)}>Dismiss</button></> : 'Encrypted · waiting for relay'}</div>)}
      <div ref={end} />
    </div>
    <footer className="compose-area">
      <Notice message={warning || state.problem} />
      {reply && <div className="compose-context"><span>Replying to {preview(reply)}</span><button className="icon" aria-label="Cancel reply" onClick={() => setReply(null)}><X size={16} /></button></div>}
      {editing && <div className="compose-context"><span>Editing message</span><button className="icon" aria-label="Cancel edit" onClick={() => { setEditing(null); setDraft(''); }}><X size={16} /></button></div>}
      {attached.length > 0 && <div className="attachment-strip">{attached.map((file, index) => <span key={`${file.name}:${index}`}><File size={15} />{file.name}<button className="icon" aria-label={`Remove ${file.name}`} disabled={sending} onClick={() => setAttached(prev => prev.filter((_, i) => index !== i))}><X size={15} /></button></span>)}</div>}
      {transfer && <div className="compose-context"><span>{transfer.name}</span><progress max={transfer.size} value={transfer.bytes} aria-label="Upload progress" /><button className="link-button" onClick={() => abort.current?.abort()}>Cancel</button></div>}
      {!canSend && <p className="subtle">{item.person ? 'This contact’s security key changed. Sending is paused.'
        : mayPost ? 'This conversation needs an up-to-date membership list before you can send.' : 'Only administrators can post in this channel.'}</p>}
      {capturingVoice && <div className="compose-context"><span role="status">
        {voice.phase === 'requesting' ? 'Waiting for microphone permission…' : voice.phase === 'recording' ? 'Recording voice message…' : 'Preparing voice message…'}
      </span><button className="link-button" onClick={voice.cancel}>Cancel recording</button></div>}
      <div className="composer">
        <input ref={files} hidden type="file" multiple onChange={event => { add(Array.from(event.target.files || [])); event.target.value = ''; }} />
        <details className="menu compose-menu"><summary className="icon" aria-label="Emoji picker"><Smile size={21} /></summary><div className="menu-panel emoji-menu">{emojis.map(emoji => <button key={emoji} disabled={!canSend} onClick={() => { setDraft(old => old + emoji); selection.current?.focus(); }}>{emoji}</button>)}</div></details>
        <button className="icon" title="Attachment" aria-label="Attachment" disabled={!canSend || sending || capturingVoice} onClick={() => pick()}><Paperclip size={21} /></button>
        <button className="icon media-button" title="Image" aria-label="Image" disabled={!canSend || sending || capturingVoice} onClick={() => pick('image/png,image/jpeg')}><ImageIcon size={20} /></button>
        <button className="icon media-button" title="Video" aria-label="Video" disabled={!canSend || sending || capturingVoice} onClick={() => pick('video/mp4,video/webm')}><Video size={21} /></button>
        {voice.phase === 'recording' ? <button className="icon" title="Stop recording" aria-label="Stop recording" onClick={voice.stop}><Square size={19} /></button> :
          <button className="icon" title="Record voice message" aria-label="Record voice message" disabled={!canSend || sending || capturingVoice || attached.length >= 8}
            onClick={() => void voice.start()}><Mic size={21} /></button>}
        <textarea ref={selection} aria-label="Type a message" placeholder="Type a message..." rows={1} value={draft} disabled={!canSend} maxLength={4096}
          onChange={event => { setDraft(event.target.value); workspace.typing(item.name); }}
          onPaste={event => { const copies = Array.from(event.clipboardData.files).filter(file => file.type.startsWith('image/')); if (copies.length) { event.preventDefault(); if (!capturingVoice) add(copies); } }}
          onKeyDown={event => { if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) { event.preventDefault(); void send(); } }} />
        <button className="button primary send" disabled={!canSend || sending || capturingVoice || (!draft.trim() && !attached.length)} onClick={() => void send()} aria-label="Send"><Send size={18} /> <span>Send</span></button>
      </div>
    </footer>
    {forward && <Modal title="Forward message" onClose={() => setForward(null)}><div className="fields"><p>Choose a contact to send a new encrypted message.</p>{state.contacts.filter(contact => contact.trust === 'trusted').map(contact => <button className="button secondary" key={contact.name}
      onClick={() => { void workspace.send(contact.name, { kind: 'text', text: preview(forward), forwarded: true }).then(() => setForward(null)).catch(failure => { setWarning(errorText(failure)); setForward(null); }); }}>{fullName(contact)}</button>)}</div></Modal>}
  </main>;
}

function fileType(name: string) {
  const suffix = name.split('.').at(-1)?.toLowerCase() || '';
  return ({ jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', mp4: 'video/mp4', webm: 'video/webm',
    mp3: 'audio/mpeg', wav: 'audio/wav', ogg: 'audio/ogg', m4a: 'audio/mp4', flac: 'audio/flac', weba: 'audio/webm' })[suffix] || '';
}

export function FileCard({ workspace, data }: { workspace: Workspace; data: Attachment }) {
  const [url, setUrl] = useState('');
  const [error, setError] = useState('');
  const [progress, setProgress] = useState<number | null>(null);
  const [full, setFull] = useState(false);
  const controller = useRef<AbortController | null>(null);
  const kind = fileType(data.name);
  const image = kind.startsWith('image/');
  const video = kind.startsWith('video/');
  const audio = kind.startsWith('audio/');
  useEffect(() => () => { if (url) URL.revokeObjectURL(url); }, [url]);
  useEffect(() => () => controller.current?.abort(), []);
  async function load(download = false) {
    if (progress !== null) return;
    if (download && url) {
      const blob = await fetch(url).then(value => value.blob());
      downloadFile(blob, data.name); return;
    }
    setError(''); setProgress(0);
    const job = new AbortController();
    controller.current = job;
    try {
      const blob = await workspace.download(data, setProgress, job.signal);
      if (download) downloadFile(blob, data.name);
      else setUrl(URL.createObjectURL(new Blob([blob], { type: kind })));
    } catch (failure) { setError(errorText(failure)); } finally { setProgress(null); }
  }
  useEffect(() => { if (image && data.size <= 1024 * 1024) void load(); }, [data.transfer]);
  return <div className="file-card">
    {image && url && <button className="thumbnail" onClick={() => setFull(true)} aria-label={`Open ${data.name}`}><img src={url} alt={data.name} /></button>}
    {video && url && <video className="file-media" src={url} controls preload="metadata" />}
    {audio && url && <audio className="file-media" src={url} controls preload="metadata" />}
    <div className="file-detail"><File size={22} /><div><strong>{data.name}</strong><small>{(data.size / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 })} KB · Encrypted file</small></div></div>
    <div className="file-actions">{(image || video || audio) && !url && <button className="link-button" onClick={() => void load()} disabled={progress !== null}>Preview</button>}
      <button className="link-button" onClick={() => void load(true)} disabled={progress !== null}>Download</button>
      {progress !== null && <><progress max={data.size} value={progress} aria-label="Download progress" /><button className="link-button" onClick={() => controller.current?.abort()}>Cancel</button></>}</div>
    <Notice message={error} />
    {full && <Modal title={data.name} onClose={() => setFull(false)}><img className="preview-image" src={url} alt={data.name} /></Modal>}
  </div>;
}

function RoomEditor({ workspace, state, prior, channel, announcement, onDone }: { workspace: Workspace; state: State; prior?: Room; channel: boolean; announcement: boolean; onDone: (id: string) => void }) {
  const [kind, setKind] = useState(prior?.manifest.kind || (channel && administrator(state.profile) ? 'channel' : 'group'));
  const [department, setDepartment] = useState(prior?.manifest.department || '');
  const [departments, setDepartments] = useState<string[]>([]);
  const [names, setNames] = useState(prior?.manifest.members.filter(member => member.name !== workspace.name).map(member => member.name) || []);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => { api<{ departments: string[] }>('departments').then(data => setDepartments(data.departments)).catch(() => {}); }, []);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError('');
    const form = new FormData(event.currentTarget);
    try { onDone(await workspace.saveRoom({ title: String(form.get('title')).trim(), description: String(form.get('description')).trim(),
      names, kind, department: kind === 'channel' ? department : '', announcement: kind === 'channel' && Boolean(form.get('announcement')) }, prior)); }
    catch (failure) { setError(errorText(failure)); } finally { setBusy(false); }
  }
  const available = state.contacts.filter(person => person.trust === 'trusted' && (kind !== 'channel' || !department || person.department === department));
  const company = announcement || prior?.manifest.title.toLowerCase() === 'company announcements';
  const companyReady = state.contacts.length === available.length && available.length <= 11;
  return <form className="fields" onSubmit={submit}>
    <label className="field">Name<input name="title" readOnly={company} defaultValue={prior?.manifest.title || (announcement ? 'Company Announcements' : '')} maxLength={80} required /></label>
    <label className="field">Description<textarea name="description" defaultValue={prior?.manifest.description} maxLength={240} rows={2} /></label>
    {administrator(state.profile) && !company && <label className="field">Type<select value={kind} onChange={event => { setKind(event.target.value as 'group' | 'channel'); setNames([]); }}><option value="group">Working group</option><option value="channel">Department channel</option></select></label>}
    {company && <><input type="hidden" name="announcement" value="on" /><p>Only administrators can post. Select the full list of active colleagues. This channel supports up to 12 accounts.</p>
      <button type="button" className="button secondary" disabled={!companyReady} onClick={() => setNames(available.map(person => person.name))}>Select all active colleagues</button></>}
    {kind === 'channel' && !company && <><label className="field">Department<select value={department} onChange={event => { setDepartment(event.target.value); setNames([]); }}><option value="">All departments</option>{departments.map(name => <option key={name}>{name}</option>)}</select></label>
      <label className="check"><input type="checkbox" name="announcement" defaultChecked={prior?.manifest.announcement ?? announcement} /> Only administrators can post</label></>}
    <fieldset className="member-list"><legend>Available contacts</legend>{available.map(person => <label key={person.name} className="check"><input type="checkbox" checked={names.includes(person.name)}
      onChange={event => setNames(old => event.target.checked ? [...old, person.name] : old.filter(name => name !== person.name))} /><Avatar person={person} size="small" /> {fullName(person)}</label>)}
      {!available.length && <small>No contacts are available to add.</small>}</fieldset>
    <Notice message={error} /><button className="button primary" disabled={busy || names.length > 11 || (company && (!companyReady || names.length !== available.length))}>{busy ? 'Saving…' : 'Save membership'}</button>
  </form>;
}
