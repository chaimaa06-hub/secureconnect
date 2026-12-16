export type Bytes = Uint8Array<ArrayBuffer>;

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const OAEP = { name: 'RSA-OAEP', label: encoder.encode('SecureConnect v1 content key') };
const PSS = { name: 'RSA-PSS', saltLength: 32 };
const RSA = { modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
const MESSAGE = 'SecureConnect v1 message\0';
const HEADER = 'SecureConnect v1 header\0';
const AUTH = 'SecureConnect v1 authentication\0';
const ROOM = 'SecureConnect room manifest v1\0';

export function format(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(format).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    const object = value as Record<string, unknown>;
    return `{${Object.keys(object).sort().map(key => `${format(key)}:${format(object[key])}`).join(',')}}`;
  }
  return JSON.stringify(value).replace(/[\u007f-\uffff]/g, char => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

export const utf8 = (value: string) => encoder.encode(value);
export const decodeText = (value: BufferSource) => decoder.decode(value);
export const random = (length: number) => crypto.getRandomValues(new Uint8Array(length));
export const identifier = () => crypto.randomUUID().replaceAll('-', '');
export const hex = (bytes: ArrayBuffer | Bytes) => Array.from(new Uint8Array(bytes), value => value.toString(16).padStart(2, '0')).join('');
export const sha256 = async (bytes: BufferSource) => hex(await crypto.subtle.digest('SHA-256', bytes));

export function b64(input: Bytes | ArrayBuffer): string {
  const bytes = new Uint8Array(input);
  let text = '';
  for (let i = 0; i < bytes.length; i += 4096) text += String.fromCharCode(...bytes.subarray(i, i + 4096));
  return btoa(text);
}

export function un64(value: string): Bytes {
  const decoded = Uint8Array.from(atob(value), byte => byte.charCodeAt(0));
  if (b64(decoded) !== value) throw new Error('Invalid binary encoding.');
  return decoded;
}

export interface PublicIdentity { public_key: string; signing_key: string }
export interface Identity extends PublicIdentity {
  decrypt: CryptoKey; sign: CryptoKey; wrap: CryptoKey; backup: ArrayBuffer; iv: Bytes;
}
interface Serialized extends PublicIdentity { encryption: string; signing: string }
export interface Pin extends PublicIdentity { fingerprint: string }

let database: Promise<IDBDatabase> | undefined;
function db() {
  return database ??= new Promise((resolve, reject) => {
    const request = indexedDB.open('secureconnect.enterprise.web', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('data');
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(new Error('This browser could not open its local key storage.'));
  });
}

export async function read<T>(key: string): Promise<T | undefined> {
  const store = await db();
  return new Promise((resolve, reject) => {
    const request = store.transaction('data').objectStore('data').get(key);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

export async function write(key: string, value: unknown): Promise<void> {
  const store = await db();
  return new Promise((resolve, reject) => {
    const transaction = store.transaction('data', 'readwrite');
    transaction.objectStore('data').put(value, key);
    transaction.oncomplete = () => resolve();
    transaction.onabort = () => reject(transaction.error);
  });
}

export async function rememberPins(key: string, observed: Record<string, Pin>): Promise<Record<string, Pin>> {
  const store = await db();
  return new Promise((resolve, reject) => {
    const transaction = store.transaction('data', 'readwrite');
    const data = transaction.objectStore('data');
    const request = data.get(key);
    let pins: Record<string, Pin> = {};
    request.onsuccess = () => {
      const previous = (request.result as Record<string, Pin> | undefined) || {};
      const newPins = Object.entries(observed).filter(([name]) => !Object.hasOwn(previous, name));
      // Keep the first stored key pair even when multiple tabs refresh the directory.
      pins = { ...previous, ...Object.fromEntries(newPins) };
      if (newPins.length) data.put(pins, key);
    };
    transaction.oncomplete = () => resolve(pins);
    transaction.onabort = () => reject(transaction.error);
  });
}

const addressKey = (address: string) => `identity:${address.trim().toLowerCase()}`;
export const getIdentity = (address: string) => read<Identity>(addressKey(address));
export const aliasIdentity = (address: string, value: Identity) => write(addressKey(address), value);
export const encryptionFingerprint = (value: PublicIdentity) => sha256(un64(value.public_key));
export const pairFingerprint = (value: PublicIdentity) => sha256(utf8(format([value.public_key, value.signing_key])));

async function protectIdentity(raw: Serialized): Promise<Identity> {
  const [decrypt, sign, wrap] = await Promise.all([
    crypto.subtle.importKey('pkcs8', un64(raw.encryption), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']),
    crypto.subtle.importKey('pkcs8', un64(raw.signing), { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['sign']),
    crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']),
  ]);
  const iv = random(12);
  const backup = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8('secureconnect-local-vault-v1') }, wrap, utf8(format(raw)));
  return { public_key: raw.public_key, signing_key: raw.signing_key, decrypt, sign, wrap, iv, backup };
}

async function generateIdentity() {
  if (!window.isSecureContext || !crypto.subtle) throw new Error('Open this workspace over HTTPS to create your browser keys.');
  const [encryption, signing] = await Promise.all([
    crypto.subtle.generateKey({ name: 'RSA-OAEP', ...RSA }, true, ['encrypt', 'decrypt']),
    crypto.subtle.generateKey({ name: 'RSA-PSS', ...RSA }, true, ['sign', 'verify']),
  ]);
  return protectIdentity({
    encryption: b64(await crypto.subtle.exportKey('pkcs8', encryption.privateKey)),
    signing: b64(await crypto.subtle.exportKey('pkcs8', signing.privateKey)),
    public_key: b64(await crypto.subtle.exportKey('spki', encryption.publicKey)),
    signing_key: b64(await crypto.subtle.exportKey('spki', signing.publicKey)),
  });
}

async function getOrCreateIdentity(key: string) {
  const prior = await read<Identity>(key);
  if (prior) return prior;
  const value = await generateIdentity();
  const store = await db();
  return new Promise<Identity>((resolve, reject) => {
    const tx = store.transaction('data', 'readwrite');
    const data = tx.objectStore('data');
    let chosen = value;
    const request = data.get(key);
    request.onsuccess = () => {
      if (request.result) chosen = request.result;
      else data.add(value, key);
    };
    tx.oncomplete = () => resolve(chosen);
    tx.onabort = () => reject(tx.error);
  });
}

export const createIdentity = (address: string) => getOrCreateIdentity(addressKey(address));

export async function stageBrowserRecovery(grant: string) {
  const challenge = await crypto.subtle.digest('SHA-256', utf8(grant));
  const identity = await getOrCreateIdentity('browser-recovery:' + hex(challenge));
  return { identity, challenge: b64(challenge) };
}

export async function installRecoveredIdentity(address: string, identity: Identity) {
  const key = addressKey(address);
  const store = await db();
  await new Promise<void>((resolve, reject) => {
    const tx = store.transaction('data', 'readwrite');
    const data = tx.objectStore('data');
    const request = data.get(key);
    request.onsuccess = () => {
      const prior = request.result as Identity | undefined;
      if (prior && prior.signing_key !== identity.signing_key) {
        data.put(prior, key + ':previous:' + prior.signing_key);
      }
      data.put(identity, key);
    };
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error);
  });
}

function encryptionKey(value: PublicIdentity) {
  return crypto.subtle.importKey('spki', un64(value.public_key), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
}

function verificationKey(value: PublicIdentity) {
  return crypto.subtle.importKey('spki', un64(value.signing_key), { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['verify']);
}

async function recoveryKey(password: string, salt: Bytes) {
  if (password.length < 14) throw new Error('Use a separate recovery passphrase with at least 14 characters.');
  const material = await crypto.subtle.importKey('raw', utf8(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', iterations: 600000, salt }, material,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function exportIdentity(address: string, identity: Identity, password: string) {
  const salt = random(16), iv = random(12);
  const key = await recoveryKey(password, salt);
  const additionalData = utf8('secureconnect-recovery-v1 ' + address.toLowerCase());
  const raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: identity.iv, additionalData: utf8('secureconnect-local-vault-v1') }, identity.wrap, identity.backup);
  try {
    const body = b64(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, key, raw));
    return JSON.stringify({ version: 1, address: address.toLowerCase(), salt: b64(salt), iv: b64(iv), body });
  } finally { new Uint8Array(raw).fill(0); }
}

export async function importIdentity(address: string, file: File, password: string) {
  if (file.size > 32 * 1024) throw new Error('Invalid SecureConnect recovery file.');
  const bundle = JSON.parse(await file.text());
  const expected = address.trim().toLowerCase();
  if (bundle.version !== 1 || bundle.address !== expected) throw new Error('This backup belongs to a different account.');
  const salt = un64(bundle.salt), iv = un64(bundle.iv);
  if (salt.length !== 16 || iv.length !== 12) throw new Error('Invalid SecureConnect recovery file.');
  const key = await recoveryKey(password, salt);
  const body = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: utf8('secureconnect-recovery-v1 ' + expected) }, key, un64(bundle.body));
  try {
    const value = await protectIdentity(JSON.parse(decodeText(body)));
    const challenge = random(32);
    const encrypted = await crypto.subtle.encrypt(OAEP, await encryptionKey(value), challenge);
    const reOpened = await crypto.subtle.decrypt(OAEP, value.decrypt, encrypted);
    const proof = await crypto.subtle.sign(PSS, value.sign, challenge);
    if (hex(challenge) !== hex(reOpened) || !await crypto.subtle.verify(PSS, await verificationKey(value), proof, challenge)) {
      throw new Error('The private keys in the backup do not match their public identity.');
    }
    const prior = await getIdentity(expected);
    if (prior && await pairFingerprint(prior) !== await pairFingerprint(value)) throw new Error('This browser already holds a different identity.');
    await aliasIdentity(expected, value);
  } finally { new Uint8Array(body).fill(0); }
}

export async function proof(identity: Identity, name: string, challenge: string, action = 'enterprise') {
  const fingerprint = await sha256(un64(identity.signing_key));
  return b64(await crypto.subtle.sign(PSS, identity.sign, utf8(AUTH + format([action, name, challenge, fingerprint]))));
}

export interface Routing { room: string; epoch: number; event: string }
export interface Envelope extends Partial<Routing> {
  v: 1 | 2; id: string; sender: string; recipient: string; sender_key: string; recipient_key: string; created: string;
  nonce: string; ciphertext: string; tag: string; to_recipient: string; to_sender: string; signature: string;
}
const headerKeys = ['v', 'id', 'sender', 'recipient', 'sender_key', 'recipient_key', 'created'] as const;
const bodyKeys = ['nonce', 'ciphertext', 'tag', 'to_recipient', 'to_sender'] as const;
const routingKeys = ['room', 'epoch', 'event'] as const;
const pick = <T extends object>(value: T, keys: readonly (keyof T)[]) => Object.fromEntries(keys.map(key => [key, value[key]]));
const headers = (value: Envelope) => value.v === 2 ? [...headerKeys, ...routingKeys] : headerKeys;

export interface Attachment { transfer: string; name: string; size: number; key: string; sha256: string }
export type Content =
  | { kind: 'text'; text: string; reply?: string; forwarded?: boolean }
  | ({ kind: 'file' } & Attachment)
  | { kind: 'edit'; target: string; text: string }
  | { kind: 'delete' | 'read'; target: string }
  | { kind: 'react'; target: string; emoji: string };

export async function seal(body: Content, sender: string, recipient: string, own: Identity, peer: PublicIdentity, route?: Routing) {
  const plaintext = utf8(format(body));
  if (!plaintext.length || plaintext.length > 4096) throw new Error('This message exceeds the 4 KB limit.');
  const nonce = random(12), secret = random(32);
  const value = {
    v: route ? 2 : 1, id: identifier(), sender, recipient,
    sender_key: await encryptionFingerprint(own), recipient_key: await encryptionFingerprint(peer),
    created: new Date().toISOString().replace('Z', '+00:00'), ...route,
  } as Envelope;
  try {
    const [aes, sendKey, receiveKey] = await Promise.all([
      crypto.subtle.importKey('raw', secret, 'AES-GCM', false, ['encrypt']), encryptionKey(own), encryptionKey(peer),
    ]);
    const [encrypted, outgoing, incoming] = await Promise.all([
      crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: utf8(HEADER + format(pick(value, headers(value)))) }, aes, plaintext),
      crypto.subtle.encrypt(OAEP, sendKey, secret), crypto.subtle.encrypt(OAEP, receiveKey, secret),
    ]);
    const ciphertext = new Uint8Array(encrypted);
    Object.assign(value, { nonce: b64(nonce), ciphertext: b64(ciphertext.slice(0, -16)), tag: b64(ciphertext.slice(-16)),
      to_sender: b64(outgoing), to_recipient: b64(incoming) });
    value.signature = b64(await crypto.subtle.sign(PSS, own.sign, utf8(MESSAGE + format(pick(value, [...headers(value), ...bodyKeys])))));
    return value;
  } finally { secret.fill(0); }
}

function join(left: Bytes, right: Bytes) {
  const output = new Uint8Array(left.length + right.length);
  output.set(left);
  output.set(right, left.length);
  return output;
}

export async function open(value: Envelope, name: string, own: Identity, peer: PublicIdentity): Promise<Content> {
  const outgoing = value.sender === name;
  if ((!outgoing && value.recipient !== name) || (value.v !== 1 && value.v !== 2) || value.sender === value.recipient) {
    throw new Error('Unexpected message recipients.');
  }
  const sender = outgoing ? own : peer;
  if (await encryptionFingerprint(sender) !== value.sender_key || await encryptionFingerprint(outgoing ? peer : own) !== value.recipient_key) {
    throw new Error('Message key changed.');
  }
  const valid = await crypto.subtle.verify(PSS, await verificationKey(sender), un64(value.signature),
    utf8(MESSAGE + format(pick(value, [...headers(value), ...bodyKeys]))));
  if (!valid) throw new Error('The message signature is invalid.');
  const secret = await crypto.subtle.decrypt(OAEP, own.decrypt, un64(outgoing ? value.to_sender : value.to_recipient));
  if (secret.byteLength !== 32) throw new Error('Invalid message key length.');
  const aes = await crypto.subtle.importKey('raw', secret, 'AES-GCM', false, ['decrypt']);
  new Uint8Array(secret).fill(0);
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: un64(value.nonce), additionalData: utf8(HEADER + format(pick(value, headers(value)))) },
    aes, join(un64(value.ciphertext), un64(value.tag)));
  const content = JSON.parse(decodeText(plaintext)) as Content;
  if (!content || !['text', 'file', 'edit', 'delete', 'read', 'react'].includes(content.kind)) throw new Error('Unsupported message content.');
  if ((content.kind === 'text' || content.kind === 'edit') && typeof content.text !== 'string') throw new Error('Invalid message text.');
  return content;
}

export interface RoomDraft {
  id: string; owner: string; epoch: number; title: string; description: string; kind: 'group' | 'channel';
  department: string; announcement: boolean; members: Array<{ name: string; key: string }>;
}
export type RoomManifest = RoomDraft & { signature: string };
export const signRoom = async (value: RoomDraft, own: Identity): Promise<RoomManifest> => ({ ...value,
  signature: b64(await crypto.subtle.sign(PSS, own.sign, utf8(ROOM + format(value)))) });

export async function verifyRoom(value: RoomManifest, owner: PublicIdentity) {
  const { signature, ...manifest } = value;
  return value.members.some(member => member.name === value.owner) &&
    value.members.find(member => member.name === value.owner)?.key === await encryptionFingerprint(owner) &&
    await crypto.subtle.verify(PSS, await verificationKey(owner), un64(signature), utf8(ROOM + format(manifest)));
}

export const CHUNK = 64 * 1024;
export const MAX_FILE = 50 * 1024 * 1024;
export function fileParameters(id: string, size: number, index: number) {
  const iv = new Uint8Array(12);
  new DataView(iv.buffer).setUint32(8, index);
  return { name: 'AES-GCM', iv, additionalData: utf8('SecureConnect attachment v1\0' + format([id, size, index, Math.min(CHUNK, size - index * CHUNK)])) };
}

export function supportedFile(name: string) {
  return name.length <= 180 && !/[\\/:<>|?*"\x00-\x1f]/.test(name) && /\.(png|jpe?g|mp4|pdf|docx?|xlsx?|pptx?|zip|mp3|wav|ogg|m4a|txt|csv|flac|weba|webm)$/i.test(name);
}
