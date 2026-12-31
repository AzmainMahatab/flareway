// Probe Worker: its Durable Object notes when each sign that a client has left arrives (leaving.py).
interface Env {
  HUB: DurableObjectNamespace;
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const hub = env.HUB.get(env.HUB.idFromName("hub"));
    const { searchParams } = new URL(request.url);
    const note = (what: string) => hub.fetch(`https://hub/note?id=${searchParams.get("id")}&what=${what}`);
    request.signal?.addEventListener("abort", () => ctx.waitUntil(note("worker-signal")));
    const upstream = new Request(request.url, request);
    const response = await hub.fetch(
      new Request(upstream, { headers: new Headers(request.headers), redirect: "manual" }),
    );
    return new Response(response.body, response);
  },
};

export class Hub {
  readonly notes: [id: string | null, what: string | null, at: number][] = [];

  async fetch(request: Request): Promise<Response> {
    const { pathname, searchParams } = new URL(request.url);
    const id = searchParams.get("id");
    if (pathname === "/log") return Response.json(this.notes);
    if (pathname === "/note") return (this.note(id, searchParams.get("what")), new Response());
    this.note(id, "asked");
    request.signal?.addEventListener("abort", () => this.note(id, "object-signal"));
    if (pathname.startsWith("/read") && request.body) void this.read(id, request.body);
    if (pathname === "/wait") return new Promise(() => setTimeout(() => {}, 28000));
    const { readable, writable } = new IdentityTransformStream();
    const writer = writable.getWriter();
    writer.closed.catch(() => this.note(id, "stream-closed"));
    writer.write(new TextEncoder().encode("data: 1\n\n")).then(() => this.note(id, "first-write-taken"));
    setTimeout(() => {
      const second = writer.write(new TextEncoder().encode("data: 2\n\n"));
      second.then(
        () => this.note(id, "late-write-taken"),
        () => this.note(id, "late-write-failed"),
      );
    }, 20000);
    return new Response(readable, { headers: { "content-type": "text/event-stream" } });
  }

  async read(id: string | null, body: ReadableStream<Uint8Array>): Promise<void> {
    const reader = body.getReader();
    let bytes = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) return this.note(id, `body-ended-${bytes}`);
        bytes += value.length;
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
    } catch {
      this.note(id, `body-failed-${bytes}`);
    }
  }

  note(id: string | null, what: string | null): void {
    this.notes.push([id, what, Date.now()]);
  }
}
