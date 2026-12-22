// Remembers, for this tab, that the user just came back from authorizing an MCP
// server and the new token has not been accepted yet. If the server answers 401
// in that state, authorizing again would only repeat the round trip.
//
// The mark expires: when the connection fails for another reason nothing clears
// it, and a token that expires hours later deserves a new authorization.
const VALID_FOR_MS = 5 * 60 * 1000;

const keyFor = (mcpServerUuid: string) =>
  `mcp_oauth_authorized_${mcpServerUuid}`;

export function markAuthorized(mcpServerUuid: string): void {
  sessionStorage.setItem(keyFor(mcpServerUuid), String(Date.now()));
}

export function wasJustAuthorized(mcpServerUuid: string): boolean {
  const authorizedAt = Number(sessionStorage.getItem(keyFor(mcpServerUuid)));
  return Date.now() - authorizedAt < VALID_FOR_MS;
}

export function clearAuthorized(mcpServerUuid: string): void {
  sessionStorage.removeItem(keyFor(mcpServerUuid));
}
