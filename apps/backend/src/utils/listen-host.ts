/**
 * Interface the backend listens on.
 *
 * Everything reaches the backend through the Next.js proxy on the same host, so
 * it stays on loopback: a signed-in user can create STDIO servers, which run
 * commands, and port 12009 must not offer that to the network. BACKEND_HOST
 * opens it where another host has to connect directly (the dev containers).
 */
export function getListenHost(
  env: Record<string, string | undefined> = process.env,
): string {
  return env.BACKEND_HOST?.trim() || "127.0.0.1";
}
