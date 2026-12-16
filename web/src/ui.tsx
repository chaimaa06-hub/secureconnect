import { useEffect, useRef, type ReactNode } from 'react';
import { CircleAlert, CircleCheck, LockKeyhole, X } from 'lucide-react';
import { Link } from 'react-router-dom';
import type { Employee } from './session';
import { fullName } from './session';

export function Brand({ compact = false }: { compact?: boolean }) {
  return <Link className="brand" to="/" aria-label="SecureConnect Enterprise home">
    <img width="40" height="40" src="/logo.svg" alt="" />
    {!compact && <span>SecureConnect <small>Enterprise</small></span>}
  </Link>;
}

export function Avatar({ person, name, size = 'normal' }: { person?: Employee; name?: string; size?: 'small' | 'normal' | 'large' }) {
  const display = person ? fullName(person) : name || 'Group';
  const letters = display.trim().split(/\s+/).slice(0, 2).map(part => part[0]).join('').toUpperCase() || '?';
  const color = Array.from(display).reduce((sum, char) => sum + char.codePointAt(0)!, 0) % 5;
  const avatar = person?.avatar && /^[A-Za-z0-9+/=]+$/.test(person.avatar) ? `data:image/png;base64,${person.avatar}` : '';
  return <span className={`avatar avatar-${color} avatar-${size}`} aria-hidden="true">
    {avatar ? <img src={avatar} alt="" /> : letters}
  </span>;
}

export function Notice({ message, success = false }: { message: string; success?: boolean }) {
  return message && <div className={`notice ${success ? 'notice-success' : ''}`} role={success ? 'status' : 'alert'}>
    {success ? <CircleCheck size={17} /> : <CircleAlert size={17} />} <span>{message}</span>
  </div>;
}

export function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const callback = useRef(onClose);
  callback.current = onClose;
  useEffect(() => { dialog.current?.showModal(); }, []);
  return <dialog ref={dialog} className="dialog" aria-label={title}
    onCancel={event => { event.preventDefault(); callback.current(); }}
    onClick={event => { if (event.target === dialog.current) callback.current(); }}>
    <section className="dialog-content"><header><h2>{title}</h2><button className="icon" onClick={onClose} aria-label="Close"><X size={20} /></button></header>{children}</section>
  </dialog>;
}

export function Empty({ title, detail, icon = <LockKeyhole size={30} /> }: { title: string; detail?: string; icon?: ReactNode }) {
  return <div className="empty"><span className="empty-icon">{icon}</span><h2>{title}</h2>{detail && <p>{detail}</p>}</div>;
}

export function downloadFile(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

export async function avatarFile(file?: File) {
  if (!file) return '';
  if (file.size > 10 * 1024 * 1024) throw new Error('Choose a profile image smaller than 10 MiB.');
  const bitmap = await createImageBitmap(file);
  try {
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = 56;
    const side = Math.min(bitmap.width, bitmap.height);
    canvas.getContext('2d')!.drawImage(bitmap, (bitmap.width - side) / 2, (bitmap.height - side) / 2, side, side, 0, 0, 56, 56);
    return canvas.toDataURL('image/png').split(',')[1];
  } finally { bitmap.close(); }
}
