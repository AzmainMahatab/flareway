// Probe Worker: /<binding>/<path> forwards to the origin through that Workers VPC binding.
const BINDINGS = { service: "SERVICE", network: "NETWORK" };

export default {
  async fetch(request, env) {
    const inbound = new URL(request.url);
    const [, kind, ...rest] = inbound.pathname.split("/");
    const binding = env[BINDINGS[kind]];
    if (!binding) return new Response("unknown binding\n", { status: 404 });
    const headers = new Headers(request.headers);
    headers.set("x-forwarded-host", inbound.host);
    const upstream = new URL(env.ORIGIN);
    upstream.pathname = `/${rest.join("/")}`;
    upstream.search = inbound.search;
    try {
      return await binding.fetch(new Request(upstream, request), { headers, redirect: "manual" });
    } catch (err) {
      return Response.json({ name: err.name, message: err.message }, { status: 599 });
    }
  },
};
