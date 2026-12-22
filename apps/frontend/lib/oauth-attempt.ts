// Remembers, for this tab, that the user just came back from authorizing an MCP
// server and the new token has not been accepted yet. If the server answers 401
// in that state, authorizing again would only repeat the round trip.
const keyFor = (mcpServerUuid: string) =>
  `mcp_oauth_authorized_${mcpServerUuid}`;

export function markAuthorized(mcpServerUuid: string): void {
  sessionStorage.setItem(keyFor(mcpServerUuid), "1");
}

export function wasJustAuthorized(mcpServerUuid: string): boolean {
  return sessionStorage.getItem(keyFor(mcpServerUuid)) !== null;
}

export function clearAuthorized(mcpServerUuid: string): void {
  sessionStorage.removeItem(keyFor(mcpServerUuid));
}
