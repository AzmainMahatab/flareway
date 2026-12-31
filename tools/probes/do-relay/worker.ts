// Probe: ways to carry one byte stream between two clients that can only dial out over HTTPS.
//
// Both ends meet in one Durable Object per session:
//   /ws/<session>/<a|b>          two WebSockets; every message goes to the other one
//   /link/<session>/<a|b>        the same, but an end may drop and dial again; the ends resume by byte offset
//   /abort/<session>             kills the Durable Object, as an eviction or a deploy would
//   /stats/<session>             which life of the object answers
//   GET  /pipe/<session>/<name>  a response that carries what the POSTs to the same pipe send
//   POST /pipe/<session>/<name>?part=N[&last]  one part; parts are joined in order
//   POST /sink                   counts an upload without a Durable Object
//   /load/<session>/<send|receive>?bytes=&size=&window=   is one end itself, at data-centre speed. A receiver tells how many
//                                bytes it took; a sender with a window keeps at most that many bytes unconfirmed.
import { DurableObject } from "cloudflare:workers";

interface Env {
  KEY: string;
  HUB: DurableObjectNamespace;
  LOAD: DurableObjectNamespace;
}

/** Joins the parts of a pipe in order: part N waits until part N-1 is done. */
interface Pipe {
  readable: ReadableStream;
  writable: WritableStream;
  turn: (part: number) => Promise<void>;
  done: (part: number) => void;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.headers.get("x-probe-key") !== env.KEY) return new Response("no", { status: 403 });
    const url = new URL(request.url);
    const [, kind, session] = url.pathname.split("/");
    if (kind === "sink") {
      let bytes = 0;
      for await (const chunk of request.body ?? []) bytes += chunk.byteLength;
      return Response.json({ bytes });
    }
    if (!session) return new Response("ready");
    if (kind === "load") return env.LOAD.get(env.LOAD.newUniqueId()).fetch(request);
    return env.HUB.get(env.HUB.idFromName(session)).fetch(request);
  },
};

export class Load extends DurableObject<Env> {
  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const [, , session = "", role] = url.pathname.split("/");
    const amount = (key: string) => Number(url.searchParams.get(key));
    const [bytes, size, window] = [amount("bytes"), amount("size"), amount("window")];
    const hub = this.env.HUB.get(this.env.HUB.idFromName(session));
    const side = role === "send" ? "a" : "b";
    const { webSocket } = await hub.fetch(`https://hub/ws/${session}/${side}`, { headers: { upgrade: "websocket" } });
    if (!webSocket) throw new Error("the hub opened no WebSocket");
    webSocket.binaryType = "arraybuffer";
    const start = Date.now();
    const { promise: ended, resolve } = Promise.withResolvers<string>();
    webSocket.addEventListener("close", (event) => resolve(`closed ${event.code} ${event.reason}`));
    webSocket.addEventListener("error", (event) => resolve(`error ${event.message}`));
    let moved = 0;
    if (role === "receive") {
      webSocket.addEventListener("message", ({ data }) => {
        moved += (data as ArrayBuffer).byteLength;
        if (window) webSocket.send(String(moved));
        if (moved >= bytes) resolve("done");
      });
      webSocket.accept();
    } else {
      const block = crypto.getRandomValues(new Uint8Array(65536));
      const message = new Uint8Array(size);
      for (let at = 0; at < size; at += block.length) message.set(block.subarray(0, size - at), at);
      let confirmed = 0;
      const push = () => {
        while (moved < bytes && (!window || moved - confirmed + size <= window)) {
          webSocket.send(message);
          moved += size;
        }
        if (moved >= bytes && (!window || confirmed >= bytes)) resolve("done");
      };
      webSocket.addEventListener("message", ({ data }) => {
        confirmed = Number(data);
        push();
      });
      webSocket.accept();
      push();
    }
    const outcome = await ended;
    return Response.json({ outcome, moved, seconds: (Date.now() - start) / 1000 });
  }
}

export class Hub extends DurableObject<Env> {
  readonly pipes = new Map<string, Pipe>();
  // Changes when the object was put to sleep or replaced.
  readonly life = crypto.randomUUID();

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const [, kind, , name = ""] = url.pathname.split("/");
    if (kind === "ws") {
      const { 0: client, 1: server } = new WebSocketPair();
      this.ctx.acceptWebSocket(server, [name]);
      return new Response(null, { status: 101, webSocket: client });
    }
    if (kind === "link") {
      for (const old of this.ctx.getWebSockets(name)) old.close(4000, "replaced");
      const { 0: client, 1: server } = new WebSocketPair();
      this.ctx.acceptWebSocket(server, [name, "link"]);
      return new Response(null, { status: 101, webSocket: client });
    }
    if (kind === "abort") this.ctx.abort("probe");
    if (kind === "stats") return Response.json({ life: this.life });
    const pipe = this.pipe(name);
    if (request.method === "GET") {
      return new Response(pipe.readable, {
        headers: { "content-type": "application/octet-stream", "cache-control": "no-store, no-transform" },
      });
    }
    const part = Number(url.searchParams.get("part"));
    await pipe.turn(part);
    try {
      await request.body?.pipeTo(pipe.writable, { preventClose: !url.searchParams.has("last") });
    } finally {
      pipe.done(part);
    }
    if (url.searchParams.has("last")) this.pipes.delete(name);
    return new Response("ok");
  }

  pipe(name: string): Pipe {
    let pipe = this.pipes.get(name);
    if (!pipe) {
      const { readable, writable } = new IdentityTransformStream();
      const gates = new Map<number, PromiseWithResolvers<void>>();
      const gate = (part: number) => {
        const known = gates.get(part) ?? Promise.withResolvers<void>();
        gates.set(part, known);
        return known;
      };
      gate(0).resolve();
      pipe = {
        readable,
        writable,
        turn: (part) => gate(part).promise,
        done: (part) => gate(part + 1).resolve(),
      };
      this.pipes.set(name, pipe);
    }
    return pipe;
  }

  override webSocketMessage(socket: WebSocket, message: string | ArrayBuffer): void {
    const [side] = this.ctx.getTags(socket);
    for (const other of this.ctx.getWebSockets(side === "a" ? "b" : "a")) {
      if (other.readyState === WebSocket.OPEN) other.send(message);
    }
  }

  override webSocketClose(socket: WebSocket, code: number): void {
    const [side, link] = this.ctx.getTags(socket);
    if (link) return;
    for (const other of this.ctx.getWebSockets(side === "a" ? "b" : "a")) other.close(1000, "peer closed");
    socket.close(code === 1005 ? 1000 : code);
  }
}
