import * as sec from './crypto';
import type { Attachment, Content, Envelope, Identity, Pin, PublicIdentity, RoomManifest } from './crypto';

export interface Employee {
  name: string; email: string; first: string; last: string; department: string | null; title: string;
  role?: 'employee' | 'admin' | 'super_admin'; state?: string; status: string; avatar: string; online?: boolean;
  last_seen?: number; last_sign_in?: number; created?: number; verified?: boolean; mfa_pending?: boolean;
}
export interface Contact extends Employee, PublicIdentity { fingerprint: string; trust: 'trusted' | 'changed' }
export interface Room { manifest: RoomManifest; created: number; frozen: boolean; verified: boolean }
export interface Message {
  id: string; peer: string; sender: string; mine: boolean; created: string; seq: number; content: Content;
  edited?: boolean; deleted?: boolean; reactions: Record<string, string>; read?: boolean;
}
interface Stored { seq: number; envelope: Envelope }
interface Queued { id: string; peer: string; action: 'send' | 'room_post'; body: Record<string, unknown>; failure?: string }
export interface Preference { pinned?: boolean; muted?: boolean; archived?: boolean; unread?: boolean; readAt?: number }
interface Snapshot {
  profile: Employee | null; contacts: Contact[]; rooms: Room[]; messages: Message[]; pending: Queued[];
  preferences: Record<string, Preference>; status: 'connecting' | 'online' | 'reconnecting' | 'closed';
  problem: string; typing: string;
}

export async function api<T>(route: string, data?: unknown, token?: string, params?: URLSearchParams): Promise<T> {
  const response = await fetch(`/api/${route}${params?.size ? `?${params}` : ''}`, {
    method: data === undefined ? 'GET' : 'POST', credentials: 'omit', redirect: 'error',
    headers: { ...(data !== undefined ? { 'Content-Type': 'application/json' } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: data === undefined ? undefined : JSON.stringify(data), signal: AbortSignal.timeout(20000),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || `SecureConnect returned ${response.status}.`);
  return result as T;
}

type Wire = { type: string; [key: string]: unknown };
interface Pending { resolve: (value: unknown) => void; reject: (error: Error) => void; timer: number }
class Channel {
  socket: WebSocket;
  private rid = 0;
  private pending = new Map<number, Pending>();
  private authenticated = false;

  constructor(token: string, credential: string, identity: Identity, name: string,
              event: (value: Wire) => void, close: (reason: string) => void) {
    const url = new URL('/ws', location.href);
    url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    this.socket = new WebSocket(url);
    const timer = window.setTimeout(() => this.socket.close(4000, 'Connection timed out'), 18000);
    this.socket.onmessage = async packet => {
      try {
        const value = JSON.parse(packet.data) as Wire;
        if (value.type === 'hello' && !this.authenticated) {
          const proof = await sec.proof(identity, name, String(value.challenge));
          this.socket.send(JSON.stringify({ type: 'enterprise', credential, token, proof }));
        } else if (value.type === 'ready' && !this.authenticated) {
          if (String(value.fingerprint) !== await sec.encryptionFingerprint(identity)) throw new Error('This workspace has a different browser identity.');
          clearTimeout(timer);
          this.authenticated = true;
          event(value);
        } else if (value.type === 'denied') {
          event(value);
        } else if (this.authenticated && (value.type === 'result' || value.type === 'error')) {
          const pending = this.pending.get(Number(value.rid));
          if (pending) {
            clearTimeout(pending.timer);
            this.pending.delete(Number(value.rid));
            if (value.type === 'result') pending.resolve(value.result);
            else pending.reject(new Error(String(value.error)));
          }
        } else if (this.authenticated) { event(value); }
      } catch (exception) {
        event({ type: 'denied', error: errorText(exception) });
        this.socket.close(4001, 'Invalid authenticated frame');
      }
    };
    this.socket.onclose = data => {
      clearTimeout(timer);
      for (const pending of this.pending.values()) {
        clearTimeout(pending.timer);
        pending.reject(new Error('The connection closed.')); 
      }
      this.pending.clear();
      close(data.code === 1008 ? data.reason || 'This session has ended.' : '');
    };
  }

  request<T>(type: string, data: Record<string, unknown> = {}) {
    return new Promise<T>((resolve, reject) => {
      if (!this.authenticated || this.socket.readyState !== WebSocket.OPEN) return reject(new Error('You are offline.'));
      const rid = ++this.rid;
      const timer = window.setTimeout(() => {
        this.pending.delete(rid);
        reject(new Error('The relay took too long to reply.'));
      }, 20000);
      this.pending.set(rid, { timer, resolve: value => resolve(value as T), reject });
      this.socket.send(JSON.stringify({ type, rid, ...data }));
    });
  }
}

export function errorText(value: unknown) {
  if (value instanceof DOMException && value.name === 'AbortError') return 'Transfer cancelled.';
  if (value instanceof TypeError && /fetch|network/i.test(value.message)) return 'The workspace is unavailable. Check your connection.';
  return value instanceof Error ? value.message : 'SecureConnect could not complete this action.';
}

export const fullName = (person: Employee) => [person.first, person.last].filter(Boolean).join(' ') || person.email;
export const administrator = (person?: Employee | null) => person?.role === 'admin' || person?.role === 'super_admin';
export const roleLabel = (role?: Employee['role']) => role === 'super_admin' ? 'Super Admin' : role === 'admin' ? 'Administrator' : 'Employee';
const checkAbort = (signal?: AbortSignal) => signal?.throwIfAborted();

export class Workspace {
  state: Snapshot = { profile: null, contacts: [], rooms: [], messages: [], pending: [], preferences: {}, status: 'connecting', problem: '', typing: '' };
  private listeners = new Set<() => void>();
  private connection?: Channel;
  private pins: Record<string, Pin> = {};
  private cached: Stored[] = [];
  private roomVersions = new Map<string, RoomManifest>();
  private decoded = new Map<string, Content>();
  private pending: Queued[] = [];
  private relayQueue = Promise.resolve();
  private flushQueue = Promise.resolve();
  private reconnectTimer = 0;
  private typingTimer = 0;
  private reconnectDelay = 1;
  private closed = false;
  private selected = '';
  private lastTyping = 0;
  token = '';

  constructor(readonly name: string, readonly email: string, readonly identity: Identity, private readonly ticket: string) {}

  subscribe = (listener: () => void) => { this.listeners.add(listener); return () => { this.listeners.delete(listener); }; };
  snapshot = () => this.state;
  profile(value: Employee) { this.update({ profile: value }); }
  completeMfa(value: Employee) {
    this.profile(value);
    this.schedule(['directory', 'rooms', 'messages']);
    void this.flush();
  }
  private update(info: Partial<Snapshot>) {
    this.state = { ...this.state, ...info };
    this.listeners.forEach(listener => listener());
  }
  private key(label: string) { return `${this.name}:${label}`; }

  async start() {
    const [pins, saved, pending, preferences] = await Promise.all([
      sec.read<Record<string, Pin>>(this.key('pins')), sec.read<Stored[]>(this.key('ciphertext')),
      sec.read<Queued[]>(this.key('pending')), sec.read<Record<string, Preference>>(this.key('preferences')),
    ]);
    this.pins = pins || {};
    this.cached = saved || [];
    this.pending = pending || [];
    this.update({ preferences: preferences || {}, pending: this.pending });
    if (!this.closed) this.connect();
  }

  private connect() {
    this.connection = new Channel(this.token || this.ticket, this.token ? 'session' : 'ticket', this.identity, this.name,
      event => this.event(event), reason => {
        if (this.closed) return;
        if (!this.token || reason) {
          this.closed = true;
          this.update({ status: 'closed', problem: reason || 'Sign-in could not reach the relay. Please try again.' });
          return;
        }
        this.update({ status: 'reconnecting', typing: '' });
        this.reconnectTimer = window.setTimeout(() => this.connect(), this.reconnectDelay * 1000);
        this.reconnectDelay = Math.min(20, this.reconnectDelay * 2);
      });
  }

  private event(event: Wire) {
    if (event.type === 'denied') {
      this.closed = true;
      this.update({ status: 'closed', problem: String(event.error) });
      this.connection?.socket.close();
    } else if (event.type === 'ready') {
      this.token = String(event.session);
      this.reconnectDelay = 1;
      const profile = event.profile as Employee;
      this.update({ profile, status: 'online', problem: '' });
      if (!profile.mfa_pending) {
        this.schedule(['directory', 'rooms', 'messages']);
        void this.flush();
      }
    } else if (event.type === 'changed' && Array.isArray(event.changes)) {
      this.schedule(event.changes);
    } else if (event.type === 'typing' && this.pins[String(event.peer)]) {
      this.update({ typing: String(event.peer) });
      clearTimeout(this.typingTimer);
      this.typingTimer = window.setTimeout(() => this.update({ typing: '' }), 3500);
    }
  }

  private schedule(changes: string[]) {
    this.relayQueue = this.relayQueue.then(async () => {
      if (this.closed || this.state.status !== 'online' || this.state.profile?.mfa_pending) return;
      if (changes.includes('directory')) await this.directory();
      if (changes.includes('directory') || changes.includes('rooms')) await this.loadRooms();
      if (changes.includes('messages')) await this.sync();
      await this.decryptHistory();
    }).catch(error => { if (!this.closed) this.update({ problem: errorText(error) }); });
  }

  request<T>(type: string, data?: Record<string, unknown>) {
    return this.connection ? this.connection.request<T>(type, data) : Promise.reject<T>(new Error('You are offline.'));
  }

  private async directory() {
    const profiles: Employee[] = [];
    let after = '';
    for (;;) {
      const page = await api<{ items: Employee[]; more: boolean }>('directory', undefined, this.token, new URLSearchParams({ after }));
      profiles.push(...page.items);
      if (!page.more) break;
      const next = page.items.at(-1)?.name;
      if (!next || next <= after) throw new Error('Invalid directory page.');
      after = next;
    }
    const directory = new Map<string, PublicIdentity & { name: string; online: boolean }>();
    after = '';
    for (;;) {
      const page = await this.request<{ users: (PublicIdentity & { name: string; online: boolean })[]; more: boolean }>('directory', { after });
      for (const person of page.users) directory.set(person.name, person);
      if (!page.more) break;
      const next = page.users.at(-1)?.name;
      if (!next || next <= after) throw new Error('Invalid public-key directory page.');
      after = next;
    }
    const observed = await Promise.all(profiles.filter(item => directory.has(item.name)).map(async person => {
      const keys = directory.get(person.name)!;
      const fingerprint = await sec.pairFingerprint(keys);
      return { ...person, ...keys, fingerprint };
    }));
    this.pins = await sec.rememberPins(this.key('pins'), Object.fromEntries(observed.map(({ name, public_key, signing_key, fingerprint }) =>
      [name, { public_key, signing_key, fingerprint }])));
    const contacts: Contact[] = observed.map(person => ({ ...person,
      trust: this.pins[person.name].fingerprint === person.fingerprint ? 'trusted' : 'changed',
    }));
    if (contacts.some(contact => contact.trust === 'changed' &&
      !this.state.contacts.some(prior => prior.trust === 'changed' && prior.name === contact.name && prior.fingerprint === contact.fingerprint))) {
      this.integrityAlert('public_key_changed');
    }
    this.update({ contacts });
  }

  private integrityAlert(reason: 'message_integrity' | 'file_integrity' | 'public_key_changed') {
    void this.request('integrity_alert', { reason }).catch(() => {});
  }

  private checkOwner(manifest: RoomManifest) {
    const owner = manifest.owner === this.name ? this.identity : this.pins[manifest.owner];
    return owner ? sec.verifyRoom(manifest, owner) : Promise.resolve(false);
  }

  private async loadRooms() {
    let after = '';
    const rooms: Room[] = [];
    const latest = await sec.read<Record<string, { epoch: number; signature: string }>>(this.key('room-versions')) || {};
    for (;;) {
      const page = await this.request<{ items: Omit<Room, 'verified'>[]; more: boolean }>('rooms', { after });
      for (const room of page.items) {
        const value = room.manifest;
        const previous = latest[value.id];
        const valid = value.members.some(member => member.name === this.name) && await this.checkOwner(value).catch(() => false);
        const verified = valid && (!previous || value.epoch > previous.epoch || value.epoch === previous.epoch && value.signature === previous.signature);
        if (verified) {
          latest[value.id] = { epoch: value.epoch, signature: value.signature };
          this.roomVersions.set(`${value.id}:${value.epoch}`, value);
        }
        rooms.push({ ...room, verified });
      }
      if (!page.more) break;
      const next = page.items.at(-1)?.manifest.id;
      if (!next || next <= after) throw new Error('Invalid group directory page.');
      after = next;
    }
    await sec.write(this.key('room-versions'), latest);
    this.update({ rooms });
  }

  private async sync() {
    let after = this.cached.at(-1)?.seq || 0;
    const saved: Stored[] = [];
    const known = new Set(this.cached.map(item => item.envelope.id));
    for (;;) {
      const page = await this.request<{ items: Stored[]; more: boolean }>('sync', { after });
      for (const item of page.items) {
        const envelope = item.envelope;
        if (!Number.isSafeInteger(item.seq) || item.seq <= after || (envelope.sender !== this.name && envelope.recipient !== this.name)) {
          throw new Error('Invalid encrypted history page.');
        }
        after = item.seq;
        if (!known.has(envelope.id)) {
          known.add(envelope.id);
          saved.push(item);
        }
      }
      if (!page.more) break;
      if (!page.items.length) throw new Error('Invalid empty history page.');
    }
    if (saved.length) {
      this.cached = [...this.cached, ...saved];
      await sec.write(this.key('ciphertext'), this.cached);
    }
  }

  private async checkMembership(envelope: Envelope) {
    if (envelope.v === 1) return true;
    const key = `${envelope.room}:${envelope.epoch}`;
    let manifest = this.roomVersions.get(key) || await sec.read<RoomManifest>(this.key(`room:${key}`));
    if (!manifest) {
      const result = await this.request<{ manifest: RoomManifest }>('room_version', { room: envelope.room, epoch: envelope.epoch });
      manifest = result.manifest;
    }
    if (manifest.id !== envelope.room || manifest.epoch !== envelope.epoch || !await this.checkOwner(manifest)) return false;
    if (!this.roomVersions.has(key)) {
      this.roomVersions.set(key, manifest);
      await sec.write(this.key(`room:${key}`), manifest);
    }
    return manifest.members.find(item => item.name === envelope.sender)?.key === envelope.sender_key &&
      manifest.members.find(item => item.name === envelope.recipient)?.key === envelope.recipient_key;
  }

  private async decryptHistory() {
    const messages: Message[] = [];
    const seen = new Set<string>();
    const accepted = new Map<string, Message>();
    for (const row of this.cached) {
      const envelope = row.envelope;
      const mine = envelope.sender === this.name;
      const counterpart = mine ? envelope.recipient : envelope.sender;
      const peer = envelope.room || counterpart;
      const id = envelope.event || envelope.id;
      const eventId = `${peer}:${envelope.sender}:${id}`;
      if (seen.has(eventId)) continue;
      const pin = this.pins[counterpart];
      if (!pin) continue;
      let content = this.decoded.get(envelope.id);
      if (!content) {
        if (!await this.checkMembership(envelope).catch(() => false)) continue;
        try {
          content = await sec.open(envelope, this.name, this.identity, pin);
          this.decoded.set(envelope.id, content);
        } catch {
          this.integrityAlert('message_integrity');
          continue;
        }
      }
      seen.add(eventId);
      if (content.kind === 'text' || content.kind === 'file') {
        const message = { id, peer, sender: envelope.sender, mine, created: envelope.created, seq: row.seq, content, reactions: {} };
        accepted.set(`${peer}:${id}`, message);
        messages.push(message);
      } else {
        const target = accepted.get(`${peer}:${content.target}`);
        if (!target) continue;
        if (content.kind === 'edit' && target.sender === envelope.sender && target.content.kind === 'text' && !target.deleted) {
          target.content = { ...target.content, text: content.text };
          target.edited = true;
        } else if (content.kind === 'delete' && target.sender === envelope.sender) {
          target.deleted = true;
        } else if (content.kind === 'react' && ['👍', '❤️', '😂', '🎉', '👀'].includes(content.emoji)) {
          target.reactions[envelope.sender] = content.emoji;
        } else if (content.kind === 'read' && !mine && target.mine) {
          for (const message of messages) { if (message.mine && message.peer === peer && message.seq <= target.seq) message.read = true; }
        }
      }
    }
    this.update({ messages });
    const newest = messages.findLast(message => message.peer === this.selected && !message.mine);
    if (newest && newest.seq > (this.state.preferences[this.selected]?.readAt || 0)) this.view(this.selected);
  }

  private trusted(name: string) {
    const contact = this.state.contacts.find(person => person.name === name);
    if (!contact || !this.pins[name]) throw new Error('The recipient’s public keys are unavailable.');
    if (contact.trust === 'changed') throw new Error('The recipient’s security key changed. Sending is paused.');
    return this.pins[name];
  }

  private members(peer: string) {
    const room = this.state.rooms.find(candidate => candidate.manifest.id === peer);
    if (!room) return { room: undefined, names: [peer] };
    if (!room.verified || room.frozen) throw new Error('This group needs a current, verified membership list.');
    if (room.manifest.announcement && !administrator(this.state.profile)) throw new Error('Only administrators can post here.');
    const names = room.manifest.members.filter(item => item.name !== this.name).map(item => item.name);
    if (!names.length) throw new Error('Add a colleague before posting to this group.');
    return { room, names };
  }

  async send(peer: string, content: Content) {
    const { room, names } = this.members(peer);
    const event = sec.identifier();
    const routing = room ? { room: peer, epoch: room.manifest.epoch, event } : undefined;
    const envelopes = await Promise.all(names.map(async name => {
      const pin = this.trusted(name);
      if (room && room.manifest.members.find(member => member.name === name)?.key !== await sec.encryptionFingerprint(pin)) {
        throw new Error('A group key changed. Ask the owner to update membership.');
      }
      return sec.seal(content, this.name, name, this.identity, pin, routing);
    }));
    this.pending = [...this.pending, { id: event, peer, action: room ? 'room_post' : 'send',
      body: room ? { envelopes } : { envelope: envelopes[0] } }];
    await sec.write(this.key('pending'), this.pending);
    this.update({ pending: this.pending });
    void this.flush();
  }

  private flush() {
    this.flushQueue = this.flushQueue.then(async () => {
      for (const item of [...this.pending]) {
        if (this.state.status !== 'online' || this.closed) break;
        if (item.failure) continue;
        try {
          await this.request(item.action, item.body);
          this.pending = this.pending.filter(pending => pending.id !== item.id);
        } catch (exception) {
          const reason = errorText(exception);
          if (this.state.status !== 'online' || /connection closed|offline|too long/i.test(reason)) break;
          item.failure = reason;
        }
        await sec.write(this.key('pending'), this.pending);
        this.update({ pending: [...this.pending] });
      }
      this.schedule(['messages']);
    });
    return this.flushQueue;
  }

  async retry(id: string, remove = false) {
    const item = this.pending.find(item => item.id === id);
    if (!item) return;
    if (remove) this.pending = this.pending.filter(item => item.id !== id);
    else delete item.failure;
    await sec.write(this.key('pending'), this.pending);
    this.update({ pending: [...this.pending] });
    if (!remove) void this.flush();
  }

  async saveRoom(draft: { title: string; description: string; names: string[]; kind: 'group' | 'channel'; department: string; announcement: boolean }, prior?: Room) {
    const id = prior?.manifest.id || sec.identifier();
    const members = [{ name: this.name, key: await sec.encryptionFingerprint(this.identity) }, ...await Promise.all(draft.names.map(async name =>
      ({ name, key: await sec.encryptionFingerprint(this.trusted(name)) })))];
    const manifest = await sec.signRoom({ id, owner: this.name, epoch: (prior?.manifest.epoch || 0) + 1, members,
      title: draft.title, description: draft.description, kind: draft.kind, department: draft.department, announcement: draft.announcement }, this.identity);
    await this.request('room_save', { manifest });
    await this.loadRooms();
    return id;
  }

  async preferences(peer: string, change: Preference) {
    const preferences = { ...this.state.preferences, [peer]: { ...this.state.preferences[peer], ...change } };
    this.update({ preferences });
    await sec.write(this.key('preferences'), preferences);
  }

  view(peer: string) {
    this.selected = peer;
    if (!peer) return;
    const last = this.state.messages.findLast(message => message.peer === peer && !message.mine);
    if (last && ((this.state.preferences[peer]?.readAt || 0) < last.seq || this.state.preferences[peer]?.unread)) {
      void this.preferences(peer, { readAt: last.seq, unread: false });
      if (!this.state.rooms.some(room => room.manifest.id === peer)) void this.send(peer, { kind: 'read', target: last.id }).catch(() => {});
    }
  }

  typing(peer: string) {
    if (this.state.status === 'online' && this.pins[peer] && Date.now() - this.lastTyping > 3000) {
      this.lastTyping = Date.now();
      void this.request('typing', { peer }).catch(() => {});
    }
  }

  async upload(peer: string, file: File, progress: (bytes: number) => void, signal?: AbortSignal) {
    if (!sec.supportedFile(file.name) || !file.size || file.size > sec.MAX_FILE) throw new Error('Choose a supported file between 1 byte and 50 MiB.');
    const target = this.members(peer);
    const recipients = target.names;
    recipients.forEach(name => this.trusted(name));
    const id = sec.identifier(), secret = sec.random(32), chunks = Math.ceil(file.size / sec.CHUNK);
    const key = await crypto.subtle.importKey('raw', secret, 'AES-GCM', false, ['encrypt']);
    const hashes = new Uint8Array(32 * chunks);
    let started = false, finished = false;
    try {
      checkAbort(signal);
      await this.request('file_begin', { id, size: file.size, recipients });
      started = true;
      for (let index = 0; index < chunks; index++) {
        checkAbort(signal);
        const content = await file.slice(index * sec.CHUNK, (index + 1) * sec.CHUNK).arrayBuffer();
        hashes.set(new Uint8Array(await crypto.subtle.digest('SHA-256', content)), index * 32);
        const encrypted = await crypto.subtle.encrypt(sec.fileParameters(id, file.size, index), key, content);
        await this.request('file_put', { id, index, payload: sec.b64(encrypted) });
        progress(Math.min(file.size, (index + 1) * sec.CHUNK));
      }
      checkAbort(signal);
      if (target.room?.manifest.epoch !== this.members(peer).room?.manifest.epoch) throw new Error('Group membership changed during this transfer. Try again.');
      await this.request('file_finish', { id });
      finished = true;
      await this.send(peer, { kind: 'file', transfer: id, size: file.size, name: file.name, key: sec.b64(secret), sha256: await sec.sha256(hashes) });
    } finally {
      secret.fill(0);
      if (started && !finished) void this.request('file_cancel', { id }).catch(() => {});
    }
  }

  async download(data: Attachment, progress: (bytes: number) => void, signal?: AbortSignal) {
    if (!sec.supportedFile(data.name) || !Number.isSafeInteger(data.size) || data.size < 1 || data.size > sec.MAX_FILE ||
        !/^[a-f0-9]{32}$/.test(data.transfer) || !/^[a-f0-9]{64}$/.test(data.sha256)) throw new Error('Invalid encrypted file descriptor.');
    const count = Math.ceil(data.size / sec.CHUNK), secret = sec.un64(data.key);
    if (secret.length !== 32) throw new Error('Invalid encrypted file key.');
    const key = await crypto.subtle.importKey('raw', secret, 'AES-GCM', false, ['decrypt']);
    secret.fill(0);
    const result: ArrayBuffer[] = [];
    const hashes = new Uint8Array(32 * count);
    for (let index = 0; index < count; index++) {
      checkAbort(signal);
      const response = await this.request<{ payload: string }>('file_get', { id: data.transfer, index });
      const payload = sec.un64(response.payload);
      const body = await crypto.subtle.decrypt(sec.fileParameters(data.transfer, data.size, index), key, payload).catch(error => {
        this.integrityAlert('file_integrity');
        throw error;
      });
      if (body.byteLength !== Math.min(sec.CHUNK, data.size - index * sec.CHUNK)) {
        this.integrityAlert('file_integrity');
        throw new Error('File chunk length changed.');
      }
      hashes.set(new Uint8Array(await crypto.subtle.digest('SHA-256', body)), index * 32);
      result.push(body);
      progress(Math.min(data.size, (index + 1) * sec.CHUNK));
    }
    checkAbort(signal);
    if (await sec.sha256(hashes) !== data.sha256) {
      this.integrityAlert('file_integrity');
      throw new Error('The downloaded file failed its integrity check.');
    }
    return new Blob(result);
  }

  async signOut() {
    this.closed = true;
    clearTimeout(this.reconnectTimer);
    clearTimeout(this.typingTimer);
    this.connection?.socket.close();
    const token = this.token;
    this.token = '';
    this.update({ status: 'closed', profile: null, messages: [], contacts: [], rooms: [], typing: '' });
    if (token) await api('logout', {}, token);
  }
}
