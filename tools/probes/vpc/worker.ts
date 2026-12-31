// Probe Worker: /<binding>/<path> forwards to the origin through that Workers VPC binding.
interface Env {
  ORIGIN: string;
  SERVICE: Fetcher;
  NETWORK: Fetcher;
}

function bindingOf(kind: string | undefined, env: Env): Fetcher | undefined {
  if (kind === "service") return env.SERVICE;
  if (kind === "network") return env.NETWORK;
  return undefined;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const inbound = new URL(request.url);
    const [, kind, ...rest] = inbound.pathname.split("/");
    const binding = bindingOf(kind, env);
    if (!binding) return new Response("unknown binding\n", { status: 404 });
    const headers = new Headers(request.headers);
    headers.set("x-forwarded-host", inbound.host);
    const upstream = new URL(env.ORIGIN);
    upstream.pathname = `/${rest.join("/")}`;
    upstream.search = inbound.search;
    try {
      return await binding.fetch(new Request(upstream, request), { headers, redirect: "manual" });
    } catch (err) {
      const { name, message } = err as Error;
      return Response.json({ name, message }, { status: 599 });
    }
  },
};
