// Why: a thread that never yields does not see that its socket was replaced, and so keeps sending on it, as an end
// behind a slow line does. It sleeps between messages to leave room for the others.
declare const self: Worker;

self.onmessage = ({ data: { url, headers } }: MessageEvent<{ url: string; headers: Record<string, string> }>) => {
  const socket = new WebSocket(url, { headers });
  socket.onopen = () => {
    for (let sent = 0; sent < 300; sent++) {
      socket.send(new Uint8Array([1]));
      Bun.sleepSync(1);
    }
    self.postMessage("done");
  };
};
