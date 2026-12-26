import { authorizedFetch } from './apiClient';

/** Split buffered SSE text into complete events plus the unfinished remainder. */
export function parseSseChunk(buffer: string): { events: Array<{ event: string; data: string }>; rest: string } {
  const blocks = buffer.split('\n\n');
  const rest = blocks.pop() ?? '';
  const events = blocks.flatMap((block) => {
    let event = 'message';
    const data: string[] = [];
    for (const line of block.split('\n')) {
      if (line.startsWith('event:')) event = line.slice(6).trim();
      else if (line.startsWith('data:')) data.push(line.slice(5).trimStart());
    }
    return data.length ? [{ event, data: data.join('\n') }] : [];
  });
  return { events, rest };
}

/** SSE over fetch, because EventSource cannot send an Authorization header. Reconnects until stopped. */
export function openAlertStream(handlers: {
  onConnected: (connected: boolean) => void;
  onAlert: (data: string) => void;
}): () => void {
  const abort = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;

  async function connect() {
    try {
      const res = await authorizedFetch('/api/alerts/stream', { signal: abort.signal });
      if (!res.ok || !res.body) throw new Error(`Stream failed: ${res.status}`);
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        const parsed = parseSseChunk(buffer + decoder.decode(value, { stream: true }));
        buffer = parsed.rest;
        for (const evt of parsed.events) {
          if (evt.event === 'connected') handlers.onConnected(true);
          if (evt.event === 'alert') handlers.onAlert(evt.data);
        }
      }
    } catch {
      // Retried below unless stopped
    }
    if (!abort.signal.aborted) {
      handlers.onConnected(false);
      timer = setTimeout(() => void connect(), 5000);
    }
  }

  void connect();
  return () => {
    abort.abort();
    if (timer) clearTimeout(timer);
  };
}
