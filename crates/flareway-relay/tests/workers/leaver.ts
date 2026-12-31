// A client that leaves: at the first bytes of an answer, or after a moment without any.
// Why a Worker: the local runtime does not tell a Worker that a client closed its connection, only that a calling Worker
// gave up. Cloudflare tells it both (tools/probes/do-relay/leaving.py).
export default {
  async fetch({ url }: Request, env: { RELAY: Fetcher }): Promise<Response> {
    const leaving = new AbortController();
    setTimeout(() => leaving.abort(), 300);
    try {
      const answer = await env.RELAY.fetch(url, { signal: leaving.signal });
      await answer.body?.getReader().read();
      leaving.abort();
    } catch {
      // Leaving ends the request with an error, which is what this Worker is for.
    }
    return new Response();
  },
};
