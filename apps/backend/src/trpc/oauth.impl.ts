import { OAuthClientInformation } from "@modelcontextprotocol/sdk/shared/auth.js";
import {
  ExchangeOAuthTokenRequestSchema,
  ExchangeOAuthTokenResponseSchema,
  GetOAuthSessionRequestSchema,
  GetOAuthSessionResponseSchema,
  RefreshOAuthTokenRequestSchema,
  RefreshOAuthTokenResponseSchema,
  StartOAuthAuthorizationRequestSchema,
  StartOAuthAuthorizationResponseSchema,
  UpsertOAuthSessionRequestSchema,
  UpsertOAuthSessionResponseSchema,
} from "@repo/zod-types";
import { z } from "zod";

import logger from "@/utils/logger";
import { toLoggableUrl } from "@/utils/redact-url";

import {
  mcpServersRepository,
  namespaceMappingsRepository,
  oauthSessionsRepository,
} from "../db/repositories";
import { OAuthSessionsSerializer } from "../db/serializers";
import {
  canModifyResource,
  canReadResource,
  canViewResourceSecrets,
} from "../lib/access-control";
import { mcpServerPool } from "../lib/metamcp/mcp-server-pool";
import { clearOverrideCache } from "../lib/metamcp/metamcp-middleware/tool-overrides.functional";
import { metaMcpServerPool } from "../lib/metamcp/metamcp-server-pool";
import { convertDbServerToParams } from "../lib/metamcp/utils";
import {
  initiateUpstreamOAuthAuthorization,
  issuersMatch,
  UpstreamAuthorizationInitError,
} from "../lib/oauth-upstream/authorization-init";
import { tryRefreshUpstreamTokens } from "../lib/oauth-upstream/refresh-on-401";
import {
  exchangeAuthorizationCode,
  OAuthTokens,
  redactToken,
  UpstreamTokenError,
} from "../lib/oauth-upstream/token-exchange";
import { resolveTokenRequestTarget } from "../lib/oauth-upstream/token-request-target";

// The redirect_uri passed in the token request MUST byte-match the one the
// SDK sent on the /authorize call. The frontend computes it as
// `getAppUrl() + "/fe-oauth/callback"` with no normalization
// (apps/frontend/lib/oauth-provider.ts), so we mirror that verbatim — no
// trailing-slash stripping. If APP_URL ends in a slash, both sides produce
// a double slash; the only requirement is that the two values match.
function resolveRedirectUri(): string {
  const appUrl = process.env.APP_URL;
  if (!appUrl) {
    throw new Error(
      "APP_URL environment variable is required for OAuth callback resolution",
    );
  }
  return appUrl + "/fe-oauth/callback";
}

function clientInfoAsRecord(
  ci: OAuthClientInformation | null | undefined,
): Record<string, unknown> | null {
  if (!ci) return null;
  return ci as unknown as Record<string, unknown>;
}

function upstreamErrorResponse(error: UpstreamTokenError) {
  return {
    success: false as const,
    error: error.oauthError?.error ?? "upstream_error",
    error_description: error.oauthError?.error_description ?? error.message,
    upstream_status: error.status,
  };
}

function initErrorResponse(error: UpstreamAuthorizationInitError) {
  return {
    success: false as const,
    error: error.code,
    error_description: error.message,
    ...(error.upstreamStatus !== undefined
      ? { upstream_status: error.upstreamStatus }
      : {}),
  };
}

// Authorize the caller against the referenced MCP server and resolve its
// upstream URL from the database.
//
// SECURITY: this function exists so the upstream URL is *never* taken
// from a caller-supplied input. Doing so would allow any authenticated
// user to direct MetaMCP's server-side fetch (and the OAuth code +
// client_secret it carries) at an attacker-controlled host.
//
// The function returns one of:
//   { ok: true, url } — owned/public server with a valid HTTP(S) URL
//   { ok: false, error } — typed error envelope safe to return to caller
type ResolveServerResult =
  | { ok: true; url: string }
  | { ok: false; error: { error: string; error_description: string } };

async function resolveOwnedServerUrl(
  mcpServerUuid: string,
  userId: string,
): Promise<ResolveServerResult> {
  const server = await mcpServersRepository.findByUuid(mcpServerUuid);
  if (!server) {
    return {
      ok: false,
      error: {
        error: "server_not_found",
        error_description: "MCP server not found",
      },
    };
  }
  // Match the access rules used elsewhere: a server with a `user_id` is
  // private to that user; a server with `user_id === null` is public, and
  // its OAuth session (a write) may only be changed by an administrator.
  if (!(await canModifyResource(server.user_id, userId))) {
    return {
      ok: false,
      error: {
        error: "access_denied",
        error_description:
          "You can only run OAuth flows against servers you own (public servers require an administrator)",
      },
    };
  }
  if (
    !server.url ||
    server.type === "STDIO" ||
    !/^https?:\/\//i.test(server.url)
  ) {
    return {
      ok: false,
      error: {
        error: "server_not_oauth_capable",
        error_description:
          "This MCP server is not an HTTP-style server, so OAuth flows are not applicable.",
      },
    };
  }
  return { ok: true, url: server.url };
}

// Pooled sessions are built from ServerParameters captured at creation time,
// so a session opened before OAuth tokens existed keeps calling the upstream
// without a token. After tokens change, rebuild them exactly like the
// mcp-servers update handler does. Failures are logged, never propagated:
// session bookkeeping must not turn a successful exchange into a failure.
async function refreshPooledSessionsAfterTokenChange(
  serverUuid: string,
): Promise<void> {
  try {
    const server = await mcpServersRepository.findByUuid(serverUuid);
    if (!server) return;

    const serverParams = await convertDbServerToParams(server);
    if (serverParams) {
      mcpServerPool
        .invalidateIdleSession(serverUuid, serverParams)
        .then(() => {
          logger.info(
            `Invalidated and refreshed idle session after OAuth token change: ${server.name} (${serverUuid})`,
          );
        })
        .catch((error) => {
          logger.error(
            `Error invalidating idle session after OAuth token change for ${server.name} (${serverUuid}):`,
            error,
          );
        });
    }

    const affectedNamespaceUuids =
      await namespaceMappingsRepository.findNamespacesByServerUuid(serverUuid);
    if (affectedNamespaceUuids.length > 0) {
      metaMcpServerPool
        .invalidateIdleServers(affectedNamespaceUuids)
        .catch((error) => {
          logger.error(
            `Error invalidating idle MetaMCP servers after OAuth token change for ${serverUuid}:`,
            error,
          );
        });
      metaMcpServerPool
        .invalidateOpenApiSessions(affectedNamespaceUuids)
        .catch((error) => {
          logger.error(
            `Error invalidating OpenAPI sessions after OAuth token change for ${serverUuid}:`,
            error,
          );
        });
      affectedNamespaceUuids.forEach((namespaceUuid) => {
        clearOverrideCache(namespaceUuid);
      });
    }
  } catch (error) {
    logger.error(
      `[oauth] failed to refresh pooled sessions after token change for ${serverUuid}:`,
      error,
    );
  }
}

export const oauthImplementations = {
  // SECURITY: oauth_sessions hold upstream access/refresh tokens, the OAuth
  // client secret and the PKCE code_verifier. The caller must be able to see
  // the referenced MCP server (owner, or public), and the secret material is
  // only returned to those allowed to modify it (owner of a private server,
  // or an administrator for a public one).
  get: async (
    input: z.infer<typeof GetOAuthSessionRequestSchema>,
    userId: string,
  ): Promise<z.infer<typeof GetOAuthSessionResponseSchema>> => {
    try {
      const server = await mcpServersRepository.findByUuid(
        input.mcp_server_uuid,
      );
      // Answer "not found" for inaccessible servers so existence of other
      // users' servers is not disclosed.
      if (!server || !canReadResource(server.user_id, userId)) {
        return {
          success: false as const,
          message: "OAuth session not found",
        };
      }

      const session = await oauthSessionsRepository.findByMcpServerUuid(
        input.mcp_server_uuid,
      );

      if (!session) {
        return {
          success: false as const,
          message: "OAuth session not found",
        };
      }

      const serialized = OAuthSessionsSerializer.serializeOAuthSession(session);
      if (await canViewResourceSecrets(server.user_id, userId)) {
        return {
          success: true as const,
          data: serialized,
          message: "OAuth session retrieved successfully",
        };
      }

      // Public server viewed by a non-administrator: expose only
      // non-secret client metadata.
      let clientInformation = serialized.client_information;
      if (clientInformation) {
        const { client_secret: _clientSecret, ...rest } = clientInformation;
        clientInformation = rest;
      }
      return {
        success: true as const,
        data: {
          ...serialized,
          client_information: clientInformation,
          tokens: null,
          code_verifier: null,
        },
        message: "OAuth session retrieved successfully",
      };
    } catch (error) {
      logger.error("Error fetching OAuth session:", error);
      return {
        success: false as const,
        message: "Failed to fetch OAuth session",
      };
    }
  },

  upsert: async (
    input: z.infer<typeof UpsertOAuthSessionRequestSchema>,
    userId: string,
  ): Promise<z.infer<typeof UpsertOAuthSessionResponseSchema>> => {
    try {
      // Only the owner of a private server, or an administrator for a public
      // server, may write its OAuth session.
      const server = await mcpServersRepository.findByUuid(
        input.mcp_server_uuid,
      );
      if (!server || !canReadResource(server.user_id, userId)) {
        return {
          success: false as const,
          error: "MCP server not found",
        };
      }
      if (!(await canModifyResource(server.user_id, userId))) {
        return {
          success: false as const,
          error:
            "Access denied: only administrators can modify OAuth sessions of public MCP servers",
        };
      }

      const session = await oauthSessionsRepository.upsert({
        mcp_server_uuid: input.mcp_server_uuid,
        ...(input.client_information && {
          client_information: input.client_information,
        }),
        ...(input.tokens && { tokens: input.tokens }),
        ...(input.code_verifier && { code_verifier: input.code_verifier }),
        // CSRF-defence nonce (#299). MUST be forwarded — omitting it here
        // silently disables state validation at `exchangeToken` because the
        // DB column stays NULL and the validator takes the back-compat
        // bypass. Pinned by the "forwards expected_state to the repo" test.
        ...(input.expected_state && {
          expected_state: input.expected_state,
        }),
        // The browser runs the SDK's own flow when it writes any of these, so
        // the authorization server recorded by `startAuthorization` no longer
        // describes the row. Without it the next token request discovers the
        // server instead of trusting a stale one.
        ...((input.client_information ||
          input.tokens ||
          input.code_verifier) && { authorization_server: null }),
      });

      if (!session) {
        return {
          success: false as const,
          error: "Failed to upsert OAuth session",
        };
      }

      return {
        success: true as const,
        data: OAuthSessionsSerializer.serializeOAuthSession(session),
        message: "OAuth session upserted successfully",
      };
    } catch (error) {
      logger.error("Error upserting OAuth session:", error);
      return {
        success: false as const,
        error: error instanceof Error ? error.message : "Internal server error",
      };
    }
  },

  // Server-side authorization-code-to-token exchange.
  //
  // The frontend's /fe-oauth/callback page forwards the authorization code
  // here instead of running the SDK's `exchangeAuthorization` in the
  // browser, because most enterprise OAuth providers (Salesforce, Okta,
  // Auth0, Microsoft Entra, ServiceNow, ...) do not return CORS headers
  // on their token endpoints. The fetch succeeds on the wire but the
  // browser blocks the response body, leaving tokens unpersisted.
  exchangeToken: async (
    input: z.infer<typeof ExchangeOAuthTokenRequestSchema>,
    userId: string,
  ): Promise<z.infer<typeof ExchangeOAuthTokenResponseSchema>> => {
    // Resolve the upstream URL from the DB (NOT from the request). This is
    // the SSRF guard: an attacker-supplied URL would otherwise steer the
    // discovery + token POST at an attacker-controlled host, leaking the
    // authorization code, PKCE verifier, client_id, and client_secret.
    const serverResolution = await resolveOwnedServerUrl(
      input.mcp_server_uuid,
      userId,
    );
    if (!serverResolution.ok) {
      return { success: false as const, ...serverResolution.error };
    }
    const serverUrl = serverResolution.url;

    const session = await oauthSessionsRepository.findByMcpServerUuid(
      input.mcp_server_uuid,
    );
    if (!session) {
      return {
        success: false as const,
        error: "session_not_found",
        error_description:
          "No OAuth session found for this MCP server. The authorize flow may have been started against a different server.",
      };
    }
    if (!session.code_verifier) {
      return {
        success: false as const,
        error: "code_verifier_missing",
        error_description:
          "OAuth session has no code_verifier. The authorize flow must be re-initiated.",
      };
    }

    // RFC 6749 §10.12 CSRF defence. `expected_state` was persisted at the
    // authorize-redirect step by `DbOAuthClientProvider.state()`. Three
    // cases:
    //
    //   - expected_state IS NULL → flow started before this column existed,
    //     OR a previous exchange already cleared it (replay). Accept for
    //     backward compat with in-flight pre-fix flows; the column will be
    //     populated on the NEXT authorize attempt and validated then.
    //   - expected_state non-null AND matches input.state → proceed; clear
    //     the column AFTER successful upstream exchange so the row can't
    //     be replayed.
    //   - expected_state non-null AND input.state missing OR mismatched →
    //     fail-closed. Includes the missing case explicitly: an attacker
    //     who omits state must not bypass the check by triggering a
    //     truthy-undefined comparison.
    //
    // Validation runs BEFORE the upstream POST so a mismatch leaks no
    // authorization code to a third party.
    if (session.expected_state) {
      if (!input.state || input.state !== session.expected_state) {
        logger.warn(
          `[oauth] state mismatch — server=${input.mcp_server_uuid} ` +
            `expected_present=true got_present=${Boolean(input.state)}`,
        );
        return {
          success: false as const,
          error: "invalid_state",
          error_description:
            "OAuth state mismatch — possible CSRF. The authorize flow must be re-initiated.",
        };
      }
    }
    const clientInformation = clientInfoAsRecord(session.client_information);
    const clientId =
      clientInformation && typeof clientInformation.client_id === "string"
        ? (clientInformation.client_id as string)
        : null;
    if (!clientId) {
      return {
        success: false as const,
        error: "client_information_missing",
        error_description:
          "OAuth session has no client_id. Dynamic registration may have failed, or the pre-registered OAuth client form was not filled in.",
      };
    }

    const clientSecret =
      typeof clientInformation?.client_secret === "string"
        ? (clientInformation.client_secret as string)
        : undefined;

    let target;
    try {
      target = await resolveTokenRequestTarget({
        serverUrl,
        clientInformation,
        binding: session.authorization_server,
      });
    } catch (error) {
      if (!(error instanceof UpstreamAuthorizationInitError)) throw error;
      logger.warn(
        `[oauth] code not exchanged, token endpoint not resolved — ` +
          `server=${input.mcp_server_uuid} error=${error.code} ` +
          `status=${error.upstreamStatus ?? "n/a"}`,
      );
      return initErrorResponse(error);
    }
    const { tokenEndpoint, authMethod } = target;

    const redirectUri = resolveRedirectUri();

    logger.info(
      `[oauth] exchanging code for tokens — server=${input.mcp_server_uuid} ` +
        `token_endpoint=${toLoggableUrl(tokenEndpoint)} auth_method=${authMethod} ` +
        `code=${redactToken(input.code)}`,
    );

    let tokens: OAuthTokens;
    try {
      tokens = await exchangeAuthorizationCode({
        tokenEndpoint,
        code: input.code,
        codeVerifier: session.code_verifier,
        redirectUri,
        clientId,
        clientSecret,
        authMethod,
        resource: target.resource,
      });
    } catch (error) {
      if (error instanceof UpstreamTokenError) {
        logger.warn(
          `[oauth] upstream token exchange failed — server=${input.mcp_server_uuid} ` +
            `status=${error.status} error=${error.oauthError?.error ?? "unknown"}`,
        );
        return upstreamErrorResponse(error);
      }
      // Any other thrown value is a programmer bug, not an upstream issue.
      // Surface it via logger.error and re-throw so tRPC returns a 500 to
      // the caller instead of masking it as `internal_error`.
      logger.error(
        `[oauth] exchangeToken unexpected error for server ${input.mcp_server_uuid}:`,
        error,
      );
      throw error;
    }

    await oauthSessionsRepository.upsert({
      mcp_server_uuid: input.mcp_server_uuid,
      tokens,
      ...(target.discovered && { authorization_server: target.discovered }),
    });

    // One-shot clear: with the upstream exchange successful, the
    // `expected_state` nonce has served its purpose. Clearing it now
    // ensures a replay of the same `code`+`state` pair would fall through
    // the back-compat NULL branch on a second exchange attempt — but since
    // the `code` itself is already burned by the upstream, the replay
    // would fail with `invalid_grant` anyway. Belt-and-braces.
    //
    // Only runs on SUCCESS — an upstream error returns above without
    // clearing, so the user can retry the exchange without re-running the
    // authorize flow.
    try {
      await oauthSessionsRepository.clearExpectedState(input.mcp_server_uuid);
    } catch (clearError) {
      // Logging only — the exchange itself already succeeded and a stale
      // expected_state will be overwritten on the next authorize attempt.
      logger.warn(
        `[oauth] failed to clear expected_state after successful exchange ` +
          `— server=${input.mcp_server_uuid}: ${
            clearError instanceof Error ? clearError.message : "unknown"
          }`,
      );
    }

    logger.info(
      `[oauth] token exchange succeeded — server=${input.mcp_server_uuid} ` +
        `access_token=${redactToken(tokens.access_token)} ` +
        `refresh_token=${redactToken(tokens.refresh_token)}`,
    );

    await refreshPooledSessionsAfterTokenChange(input.mcp_server_uuid);

    return {
      success: true as const,
      message: "OAuth tokens persisted",
    };
  },

  // Server-side refresh-token grant. Companion to exchangeToken — same CORS
  // rationale. Reads the current refresh_token from oauth_sessions, POSTs
  // to the upstream token endpoint, persists the new tokens (preserving the
  // refresh_token if the response omits it).
  // tRPC frontend mutation. Delegates to the shared refresh primitive so
  // an in-process mutex collapses simultaneous refresh attempts (including
  // a proxy 401 retry) into a single upstream POST. Without the mutex,
  // providers that rotate refresh tokens would consume the token on the
  // first call and reject the second with `invalid_grant`.
  refreshToken: async (
    input: z.infer<typeof RefreshOAuthTokenRequestSchema>,
    userId: string,
  ): Promise<z.infer<typeof RefreshOAuthTokenResponseSchema>> => {
    const serverResolution = await resolveOwnedServerUrl(
      input.mcp_server_uuid,
      userId,
    );
    if (!serverResolution.ok) {
      return { success: false as const, ...serverResolution.error };
    }

    const result = await tryRefreshUpstreamTokens({
      uuid: input.mcp_server_uuid,
      name: "frontend-refresh",
      url: serverResolution.url,
    });

    switch (result.status) {
      case "refreshed":
        await refreshPooledSessionsAfterTokenChange(input.mcp_server_uuid);
        return { success: true as const, message: "OAuth tokens refreshed" };
      case "no_session":
        return {
          success: false as const,
          error: "session_not_found",
          error_description: "No OAuth session for this MCP server.",
        };
      case "no_refresh_token":
        return {
          success: false as const,
          error: "no_refresh_token",
          error_description:
            "OAuth session has no refresh_token; the user must re-authorize.",
        };
      case "no_client_id":
        return {
          success: false as const,
          error: "client_information_missing",
          error_description:
            "OAuth session has no client_id; cannot refresh tokens.",
        };
      case "failed":
        return {
          success: false as const,
          error: result.error ?? "upstream_error",
          error_description: result.errorDescription,
          upstream_status: result.upstreamStatus,
        };
    }
  },

  // Server-side OAuth authorization initiation (RFC 9728 + RFC 8414/OIDC +
  // RFC 7591 DCR + PKCE S256 + CSRF state). Keeps discovery and dynamic
  // client registration out of the browser so upstream providers that omit
  // CORS headers on `.well-known/*` or `/register` still work.
  startAuthorization: async (
    input: z.infer<typeof StartOAuthAuthorizationRequestSchema>,
    userId: string,
  ): Promise<z.infer<typeof StartOAuthAuthorizationResponseSchema>> => {
    const serverResolution = await resolveOwnedServerUrl(
      input.mcp_server_uuid,
      userId,
    );
    if (!serverResolution.ok) {
      return { success: false as const, ...serverResolution.error };
    }
    const serverUrl = serverResolution.url;

    const existingSession = await oauthSessionsRepository.findByMcpServerUuid(
      input.mcp_server_uuid,
    );
    const redirectUri = resolveRedirectUri();

    let initResult;
    try {
      initResult = await initiateUpstreamOAuthAuthorization({
        serverUrl,
        redirectUri,
        existingClientInformation: clientInfoAsRecord(
          existingSession?.client_information,
        ),
      });
    } catch (error) {
      if (error instanceof UpstreamAuthorizationInitError) {
        logger.warn(
          `[oauth] startAuthorization failed — server=${input.mcp_server_uuid} ` +
            `error=${error.code} status=${error.upstreamStatus ?? "n/a"}`,
        );
        return initErrorResponse(error);
      }
      logger.error(
        `[oauth] startAuthorization unexpected error for server ${input.mcp_server_uuid}:`,
        error,
      );
      throw error;
    }

    // This write replaces the client and the recorded authorization server. A
    // refresh token issued to the previous ones is useless with the new pair and
    // would be sent to a server that never issued it, so drop it. The access
    // token stays: it only goes to the MCP server and may still be valid.
    const previousServer = existingSession?.authorization_server;
    const newServer = initResult.authorizationServer;
    const refreshTokenIsStale =
      initResult.registeredNewClient ||
      (previousServer != null &&
        (!issuersMatch(previousServer.issuer, newServer.issuer) ||
          previousServer.token_endpoint !== newServer.token_endpoint));

    await oauthSessionsRepository.upsert({
      mcp_server_uuid: input.mcp_server_uuid,
      client_information: initResult.clientInformation,
      code_verifier: initResult.codeVerifier,
      expected_state: initResult.expectedState,
      authorization_server: newServer,
      ...(refreshTokenIsStale &&
        existingSession?.tokens?.refresh_token && {
          tokens: { ...existingSession.tokens, refresh_token: undefined },
        }),
    });

    logger.info(
      `[oauth] authorization initiated — server=${input.mcp_server_uuid} ` +
        `issuer=${toLoggableUrl(initResult.issuer)} ` +
        `registered_new_client=${initResult.registeredNewClient} ` +
        `state=${redactToken(initResult.expectedState)}`,
    );

    return {
      success: true as const,
      authorization_url: initResult.authorizationUrl,
    };
  },
};
