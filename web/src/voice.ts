import { useEffect, useRef, useState } from 'react';
import { MAX_FILE } from './crypto';

type Phase = 'idle' | 'requesting' | 'recording' | 'stopping';
type Capture = { release: () => void; stop?: () => void };

const formats = [
  { type: 'audio/webm;codecs=opus', extension: 'weba' },
  { type: 'audio/ogg;codecs=opus', extension: 'ogg' },
  { type: 'audio/mp4', extension: 'm4a' },
];

export function useVoiceRecorder(enabled: boolean, onFile: (file: File) => void, onError: (message: string) => void) {
  const [phase, setPhase] = useState<Phase>('idle');
  const active = useRef<Capture | null>(null);

  function cancel() {
    const capture = active.current;
    active.current = null;
    capture?.release();
    setPhase('idle');
  }

  useEffect(() => () => {
    const capture = active.current;
    active.current = null;
    capture?.release();
  }, []);
  useEffect(() => { if (!enabled && active.current) cancel(); }, [enabled]);

  async function start() {
    if (!enabled || active.current) return;
    if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
      onError('Voice recording requires a supported browser and a secure connection.');
      return;
    }
    const format = formats.find(({ type }) => MediaRecorder.isTypeSupported(type));
    if (!format) {
      onError('This browser cannot record a supported audio file.');
      return;
    }

    let stream: MediaStream | undefined;
    const capture: Capture = { release: () => stream?.getTracks().forEach(track => track.stop()) };
    active.current = capture;
    setPhase('requesting');
    onError('');
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      if (active.current !== capture) {
        capture.release();
        return;
      }
      const recorder = new MediaRecorder(stream, { mimeType: format.type });
      const chunks: Blob[] = [];
      let size = 0;
      capture.stop = () => { if (recorder.state !== 'inactive') recorder.stop(); };
      recorder.ondataavailable = ({ data }) => {
        if (active.current !== capture || !data.size) return;
        size += data.size;
        if (size > MAX_FILE) {
          cancel();
          onError('The voice message exceeds the 50 MiB attachment limit.');
          return;
        }
        chunks.push(data);
      };
      recorder.onstop = () => {
        if (active.current !== capture) return;
        cancel();
        if (!size) { onError('No audio was recorded. Try again.'); return; }
        onFile(new File(chunks, `Voice message.${format.extension}`, { type: recorder.mimeType || format.type }));
      };
      recorder.onerror = () => {
        if (active.current !== capture) return;
        cancel();
        onError('The voice recording was interrupted. Try again.');
      };
      recorder.start(1000);
      setPhase('recording');
    } catch (failure) {
      if (active.current !== capture) return;
      cancel();
      onError(failure instanceof DOMException && failure.name === 'NotAllowedError'
        ? 'Allow microphone access in your browser to record a voice message.'
        : 'Could not start the microphone. Check that an audio input is available.');
    }
  }

  function stop() {
    setPhase('stopping');
    active.current?.stop?.();
  }

  return { phase, start, stop, cancel };
}
