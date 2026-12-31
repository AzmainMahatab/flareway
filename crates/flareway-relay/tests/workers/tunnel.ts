// Stands in for the tunnel binding: both are called as `env.TUNNEL.fetch`, and either may throw.
const MARKER = { "x-flareway-connector": "1" };

export default {
  fetch(request: Request): Response {
    const url = new URL(request.url);
    if (url.pathname === "/offline") throw new Error("ProxyError: destination_not_found");
    const host = request.headers.get("x-forwarded-host");
    if (url.pathname === "/moved") {
      return new Response(null, { status: 302, headers: { ...MARKER, location: `http://${host}/new` } });
    }
    return new Response(`${url.href} ${host}`, { headers: MARKER });
  },
};
