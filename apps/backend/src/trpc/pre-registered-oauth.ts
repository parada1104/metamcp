import { OAuthClientInformation } from "@modelcontextprotocol/sdk/shared/auth.js";
import { DatabaseOAuthSession, OAuthClientInfoRequest } from "@repo/zod-types";

import type { OAuthSessionsRepository } from "../db/repositories/oauth-sessions.repo";
import { nonEmptyString } from "../lib/oauth-upstream/authorization-init";

// Build the full `oauth_sessions.client_information` jsonb from
// user-supplied pre-registration fields. `redirect_uris` is derived
// server-side from APP_URL so the user cannot misconfigure MetaMCP's
// own callback path.
export function buildPreRegisteredClientInformation(
  oauth: OAuthClientInfoRequest,
  redirectUri: string,
): Record<string, unknown> | null {
  if (!oauth.client_id || oauth.client_id.trim() === "") {
    return null;
  }

  const clientInfo: Record<string, unknown> = {
    client_id: oauth.client_id.trim(),
    redirect_uris: [redirectUri],
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    token_endpoint_auth_method: oauth.token_endpoint_auth_method ?? "none",
  };

  if (oauth.client_secret && oauth.client_secret.trim() !== "") {
    clientInfo.client_secret = oauth.client_secret;
  }
  if (oauth.scope && oauth.scope.trim() !== "") {
    clientInfo.scope = oauth.scope.trim();
  }
  if (
    oauth.authorization_endpoint &&
    oauth.authorization_endpoint.trim() !== ""
  ) {
    clientInfo.authorization_endpoint = oauth.authorization_endpoint.trim();
  }
  if (oauth.token_endpoint && oauth.token_endpoint.trim() !== "") {
    clientInfo.token_endpoint = oauth.token_endpoint.trim();
  }

  return clientInfo;
}

// Resolve MetaMCP's own OAuth callback URL from APP_URL.
export function resolveRedirectUri(): string {
  const appUrl = process.env.APP_URL;
  if (!appUrl) {
    throw new Error(
      "APP_URL environment variable is required to derive the OAuth callback URL",
    );
  }
  return `${appUrl.replace(/\/$/, "")}/fe-oauth/callback`;
}

// Whether the stored refresh token still belongs with the edited client: same
// client_id, and token requests still go to the same endpoint. Rotating the
// secret or changing the scope does not affect that.
function keepsClientAndTokenEndpoint(
  session: DatabaseOAuthSession,
  clientInfo: Record<string, unknown>,
): boolean {
  const previous = session.client_information as Record<string, unknown> | null;
  if (previous?.client_id !== clientInfo.client_id) return false;

  const previousEndpoint = nonEmptyString(previous?.token_endpoint);
  const newEndpoint = nonEmptyString(clientInfo.token_endpoint);
  if (!newEndpoint) return !previousEndpoint;
  return (
    newEndpoint ===
    (previousEndpoint ?? session.authorization_server?.token_endpoint)
  );
}

// Persist (or wipe) the pre-registered OAuth client information attached to
// an MCP server. Called after a server upsert when the request includes the
// optional `oauth_client_info` block.
export async function persistPreRegisteredOAuthClient(
  mcpServerUuid: string,
  oauth: OAuthClientInfoRequest,
  repo: OAuthSessionsRepository,
): Promise<void> {
  const clientInfo = buildPreRegisteredClientInformation(
    oauth,
    resolveRedirectUri(),
  );

  const existing = await repo.findByMcpServerUuid(mcpServerUuid);

  // If client_id is absent the section was effectively cleared by the user.
  // Drop any pre-registered session so the SDK falls back to dynamic
  // registration on the next authorize attempt.
  if (!clientInfo) {
    if (existing) {
      await repo.deleteByMcpServerUuid(mcpServerUuid);
    }
    return;
  }

  const sameGrant =
    existing !== undefined && keepsClientAndTokenEndpoint(existing, clientInfo);

  await repo.upsert({
    mcp_server_uuid: mcpServerUuid,
    // The repo type narrows `client_information` to the MCP SDK's 4-field
    // OAuthClientInformation. The underlying jsonb column accepts the full
    // RFC 7591 shape we want to round-trip, so we widen via an explicit cast.
    client_information: clientInfo as unknown as OAuthClientInformation,
    // The recorded server and the refresh token belong to the previous client.
    // With the new one, the next refresh would send that token to a server that
    // never issued it. The access token stays: it only goes to the MCP server.
    ...(!sameGrant && {
      authorization_server: null,
      ...(existing?.tokens?.refresh_token && {
        tokens: { ...existing.tokens, refresh_token: undefined },
      }),
    }),
  });
}
