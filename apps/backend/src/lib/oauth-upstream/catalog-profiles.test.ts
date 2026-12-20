import { createHash } from "node:crypto";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../db/repositories", () => ({
  oauthSessionsRepository: {
    findByMcpServerUuid: vi.fn(),
    upsert: vi.fn(),
  },
}));

vi.mock("../../utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

import {
  discoverMetadataForTokenEndpoint,
  initiateUpstreamOAuthAuthorization,
} from "./authorization-init";
import {
  exchangeAuthorizationCode,
  refreshAccessToken,
  resolveTokenEndpoint,
  resolveTokenEndpointAuthMethod,
} from "./token-exchange";

type FetchImpl = typeof fetch;

const REDIRECT_URI = "https://metamcp.example.com/fe-oauth/callback";
const ATLASSIAN_AS =
  "https://auth.atlassian.com/VCeDsk8ZHncYF1g234fKtc4lNipbBhu3";
const ATLASSIAN_AS_METADATA_URL =
  "https://auth.atlassian.com/.well-known/oauth-authorization-server/VCeDsk8ZHncYF1g234fKtc4lNipbBhu3";
const ATLASSIAN_DCR_URL = `${ATLASSIAN_AS}/dcr/register`;
const ATLASSIAN_TOKEN_URL = "https://auth.atlassian.com/oauth/token";

const jsonResponse = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

const textResponse = (status: number, body: string): Response =>
  new Response(body, {
    status,
    headers: { "Content-Type": "text/plain" },
  });

describe("ai-specs-cli HTTP OAuth catalog profiles", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("Trello (https://mcp.trello.com/v1): cross-origin Atlassian AS, root PRM 503, DCR, prompt=consent, resource, token exchange & refresh", async () => {
    const serverUrl = "https://mcp.trello.com/v1";
    let dcrBody: Record<string, unknown> | null = null;
    const tokenCalls: { url: string; grantType: string | null }[] = [];

    const fetchImpl = vi.fn<FetchImpl>(async (url, init) => {
      const urlStr = String(url);

      if (
        urlStr ===
        "https://mcp.trello.com/.well-known/oauth-protected-resource/v1"
      ) {
        return jsonResponse(200, {
          resource: serverUrl,
          authorization_servers: [ATLASSIAN_AS],
          scopes_supported: [
            "read:trello:boards",
            "write:trello:cards",
            "offline_access",
          ],
        });
      }
      if (
        urlStr === "https://mcp.trello.com/.well-known/oauth-protected-resource"
      ) {
        return textResponse(503, "edge unavailable");
      }
      if (urlStr === ATLASSIAN_AS_METADATA_URL) {
        return jsonResponse(200, {
          issuer: ATLASSIAN_AS,
          authorization_endpoint: "https://auth.atlassian.com/authorize",
          token_endpoint: ATLASSIAN_TOKEN_URL,
          registration_endpoint: ATLASSIAN_DCR_URL,
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
          token_endpoint_auth_methods_supported: ["none"],
        });
      }
      if (urlStr === ATLASSIAN_DCR_URL && init?.method === "POST") {
        dcrBody = JSON.parse(String(init.body)) as Record<string, unknown>;
        return jsonResponse(201, {
          client_id: "trello-dcr-client",
          token_endpoint_auth_method: "none",
        });
      }
      if (urlStr === ATLASSIAN_TOKEN_URL && init?.method === "POST") {
        const body = init.body as URLSearchParams;
        tokenCalls.push({ url: urlStr, grantType: body.get("grant_type") });
        if (body.get("grant_type") === "authorization_code") {
          return jsonResponse(200, {
            access_token: "trello-at-1",
            token_type: "Bearer",
            expires_in: 3600,
            refresh_token: "trello-rt-1",
            scope: "read:trello:boards write:trello:cards offline_access",
          });
        }
        return jsonResponse(200, {
          access_token: "trello-at-2",
          token_type: "Bearer",
          expires_in: 3600,
        });
      }
      return textResponse(404, "not found");
    });

    const init = await initiateUpstreamOAuthAuthorization({
      serverUrl,
      redirectUri: REDIRECT_URI,
      existingClientInformation: null,
      fetchImpl,
    });

    expect(init.registeredNewClient).toBe(true);
    expect(init.issuer).toBe(ATLASSIAN_AS);
    expect(init.clientInformation).toMatchObject({
      client_id: "trello-dcr-client",
      issuer: ATLASSIAN_AS,
    });
    expect(dcrBody).toMatchObject({
      redirect_uris: [REDIRECT_URI],
      token_endpoint_auth_method: "none",
      scope: "read:trello:boards write:trello:cards offline_access",
    });

    const authUrl = new URL(init.authorizationUrl);
    expect(authUrl.origin + authUrl.pathname).toBe(
      "https://auth.atlassian.com/authorize",
    );
    expect(authUrl.searchParams.get("client_id")).toBe("trello-dcr-client");
    expect(authUrl.searchParams.get("prompt")).toBe("consent");
    expect(authUrl.searchParams.get("resource")).toBe(serverUrl);
    expect(authUrl.searchParams.get("code_challenge_method")).toBe("S256");
    expect(authUrl.searchParams.get("code_challenge")).toBe(
      createHash("sha256").update(init.codeVerifier).digest("base64url"),
    );

    const discovered = await discoverMetadataForTokenEndpoint({
      serverUrl,
      clientInformation: init.clientInformation,
      legacyDiscover: async () => null,
      contextLabel: "trello-exchange",
      fetchImpl,
    });
    const tokenEndpoint = resolveTokenEndpoint({
      clientInformation: init.clientInformation,
      discovered,
      serverUrl,
    });
    expect(tokenEndpoint).toBe(ATLASSIAN_TOKEN_URL);

    const authMethod = resolveTokenEndpointAuthMethod({
      clientInformation: init.clientInformation,
      discovered,
      hasSecret: false,
    });
    expect(authMethod).toBe("none");

    const tokens = await exchangeAuthorizationCode({
      tokenEndpoint,
      code: "trello-auth-code",
      codeVerifier: init.codeVerifier,
      redirectUri: REDIRECT_URI,
      clientId: init.clientInformation.client_id,
      authMethod,
      fetchImpl,
    });
    expect(tokens.access_token).toBe("trello-at-1");
    expect(tokens.refresh_token).toBe("trello-rt-1");

    const refreshed = await refreshAccessToken({
      tokenEndpoint,
      refreshToken: tokens.refresh_token ?? "",
      clientId: init.clientInformation.client_id,
      authMethod,
      scope: tokens.scope,
      fetchImpl,
    });
    expect(refreshed.access_token).toBe("trello-at-2");
    expect(refreshed.refresh_token).toBe("trello-rt-1");

    expect(tokenCalls).toEqual([
      { url: ATLASSIAN_TOKEN_URL, grantType: "authorization_code" },
      { url: ATLASSIAN_TOKEN_URL, grantType: "refresh_token" },
    ]);
  });

  it("Atlassian Jira / Bitbucket (https://mcp.atlassian.com/v2/mcp): root PRM 404, cross-origin AS, full auth init + token/refresh discovery", async () => {
    const serverUrl = "https://mcp.atlassian.com/v2/mcp";
    const fetchImpl = vi.fn<FetchImpl>(async (url, init) => {
      const urlStr = String(url);

      if (
        urlStr ===
        "https://mcp.atlassian.com/.well-known/oauth-protected-resource/v2/mcp"
      ) {
        return jsonResponse(200, {
          resource: serverUrl,
          authorization_servers: [ATLASSIAN_AS],
          scopes_supported: [
            "read:jira-work",
            "read:bitbucket",
            "offline_access",
          ],
        });
      }
      if (
        urlStr ===
        "https://mcp.atlassian.com/.well-known/oauth-protected-resource"
      ) {
        return textResponse(404, "not found");
      }
      if (urlStr === ATLASSIAN_AS_METADATA_URL) {
        return jsonResponse(200, {
          issuer: ATLASSIAN_AS,
          authorization_endpoint: "https://auth.atlassian.com/authorize",
          token_endpoint: ATLASSIAN_TOKEN_URL,
          registration_endpoint: ATLASSIAN_DCR_URL,
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
          token_endpoint_auth_methods_supported: ["none"],
        });
      }
      if (urlStr === ATLASSIAN_DCR_URL && init?.method === "POST") {
        return jsonResponse(201, {
          client_id: "atlassian-dcr-client",
          token_endpoint_auth_method: "none",
        });
      }
      if (urlStr === ATLASSIAN_TOKEN_URL && init?.method === "POST") {
        const body = init.body as URLSearchParams;
        if (body.get("grant_type") === "authorization_code") {
          return jsonResponse(200, {
            access_token: "atlassian-at-1",
            token_type: "Bearer",
            refresh_token: "atlassian-rt-1",
          });
        }
        return jsonResponse(200, {
          access_token: "atlassian-at-2",
          token_type: "Bearer",
          refresh_token: "atlassian-rt-2",
        });
      }
      return textResponse(404, "not found");
    });

    const init = await initiateUpstreamOAuthAuthorization({
      serverUrl,
      redirectUri: REDIRECT_URI,
      existingClientInformation: null,
      fetchImpl,
    });

    const authUrl = new URL(init.authorizationUrl);
    expect(init.registeredNewClient).toBe(true);
    expect(authUrl.searchParams.get("resource")).toBe(serverUrl);
    expect(authUrl.searchParams.get("prompt")).toBe("consent");
    expect(authUrl.origin + authUrl.pathname).toBe(
      "https://auth.atlassian.com/authorize",
    );

    const discovered = await discoverMetadataForTokenEndpoint({
      serverUrl,
      clientInformation: init.clientInformation,
      legacyDiscover: async () => ({
        token_endpoint: "https://mcp.atlassian.com/legacy-token",
      }),
      contextLabel: "atlassian-refresh",
      fetchImpl,
    });
    const tokenEndpoint = resolveTokenEndpoint({
      clientInformation: init.clientInformation,
      discovered,
      serverUrl,
    });
    expect(tokenEndpoint).toBe(ATLASSIAN_TOKEN_URL);

    // Also verify tryRefreshUpstreamTokens resolves the cross-origin token endpoint
    const repos = await import("../../db/repositories");
    const { tryRefreshUpstreamTokens } = await import("./refresh-on-401");
    vi.mocked(
      repos.oauthSessionsRepository.findByMcpServerUuid,
    ).mockResolvedValue({
      mcp_server_uuid: "00000000-0000-0000-0000-0000000000bb",
      client_information: init.clientInformation,
      tokens: {
        access_token: "atlassian-at-1",
        token_type: "Bearer",
        refresh_token: "atlassian-rt-1",
      },
      code_verifier: null,
    } as never);
    vi.mocked(repos.oauthSessionsRepository.upsert).mockResolvedValue(
      {} as never,
    );
    vi.spyOn(globalThis, "fetch").mockImplementation(fetchImpl);

    const refreshResult = await tryRefreshUpstreamTokens({
      uuid: "00000000-0000-0000-0000-0000000000bb",
      name: "Atlassian",
      url: serverUrl,
    });
    expect(refreshResult.status).toBe("refreshed");
    expect(refreshResult.tokens?.access_token).toBe("atlassian-at-2");
    expect(refreshResult.tokens?.refresh_token).toBe("atlassian-rt-2");
  });

  it("Linear (https://mcp.linear.app/mcp): same-origin AS, /mcp PRM 200, full auth init + token/refresh discovery", async () => {
    const serverUrl = "https://mcp.linear.app/mcp";
    const linearAs = "https://mcp.linear.app";
    const linearTokenUrl = "https://mcp.linear.app/token";
    const linearDcrUrl = "https://mcp.linear.app/register";

    const fetchImpl = vi.fn<FetchImpl>(async (url, init) => {
      const urlStr = String(url);

      if (
        urlStr ===
        "https://mcp.linear.app/.well-known/oauth-protected-resource/mcp"
      ) {
        return jsonResponse(200, {
          resource: serverUrl,
          authorization_servers: [linearAs],
          scopes_supported: ["read", "write"],
        });
      }
      if (
        urlStr ===
        "https://mcp.linear.app/.well-known/oauth-authorization-server"
      ) {
        return jsonResponse(200, {
          issuer: linearAs,
          authorization_endpoint: "https://mcp.linear.app/authorize",
          token_endpoint: linearTokenUrl,
          registration_endpoint: linearDcrUrl,
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
          token_endpoint_auth_methods_supported: ["none"],
        });
      }
      if (urlStr === linearDcrUrl && init?.method === "POST") {
        return jsonResponse(201, {
          client_id: "linear-dcr-client",
          token_endpoint_auth_method: "none",
        });
      }
      if (urlStr === linearTokenUrl && init?.method === "POST") {
        const body = init.body as URLSearchParams;
        if (body.get("grant_type") === "authorization_code") {
          return jsonResponse(200, {
            access_token: "linear-at-1",
            token_type: "Bearer",
            refresh_token: "linear-rt-1",
          });
        }
        return jsonResponse(200, {
          access_token: "linear-at-2",
          token_type: "Bearer",
        });
      }
      return textResponse(404, "not found");
    });

    const init = await initiateUpstreamOAuthAuthorization({
      serverUrl,
      redirectUri: REDIRECT_URI,
      existingClientInformation: null,
      fetchImpl,
    });

    const authUrl = new URL(init.authorizationUrl);
    expect(init.registeredNewClient).toBe(true);
    expect(init.issuer).toBe(linearAs);
    expect(authUrl.origin + authUrl.pathname).toBe(
      "https://mcp.linear.app/authorize",
    );
    expect(authUrl.searchParams.get("client_id")).toBe("linear-dcr-client");
    expect(authUrl.searchParams.get("resource")).toBe(serverUrl);
    expect(authUrl.searchParams.get("scope")).toBe("read write");
    expect(authUrl.searchParams.get("prompt")).toBeNull();

    const discovered = await discoverMetadataForTokenEndpoint({
      serverUrl,
      clientInformation: init.clientInformation,
      legacyDiscover: async () => null,
      contextLabel: "linear-exchange",
      fetchImpl,
    });
    const tokenEndpoint = resolveTokenEndpoint({
      clientInformation: init.clientInformation,
      discovered,
      serverUrl,
    });
    expect(tokenEndpoint).toBe(linearTokenUrl);

    const tokens = await exchangeAuthorizationCode({
      tokenEndpoint,
      code: "linear-auth-code",
      codeVerifier: init.codeVerifier,
      redirectUri: REDIRECT_URI,
      clientId: init.clientInformation.client_id,
      authMethod: "none",
      fetchImpl,
    });
    expect(tokens.access_token).toBe("linear-at-1");

    const refreshed = await refreshAccessToken({
      tokenEndpoint,
      refreshToken: tokens.refresh_token ?? "",
      clientId: init.clientInformation.client_id,
      authMethod: "none",
      fetchImpl,
    });
    expect(refreshed.access_token).toBe("linear-at-2");
    expect(refreshed.refresh_token).toBe("linear-rt-1");
  });

  it("OpenProject / Jinna: preserves pre-registered client_information without DCR and exchanges/refreshes cleanly", async () => {
    const serverUrl = "https://openproject.example.com/mcp";
    const preRegistered = {
      client_id: "openproject-static-client",
      client_secret: "openproject-secret",
      authorization_endpoint: "https://openproject.example.com/oauth/authorize",
      token_endpoint: "https://openproject.example.com/oauth/token",
      token_endpoint_auth_method: "client_secret_post",
      scope: "api_v3",
    };

    let dcrAttempted = false;
    const fetchImpl = vi.fn<FetchImpl>(async (url, init) => {
      const urlStr = String(url);
      if (urlStr.includes("/register")) {
        dcrAttempted = true;
        return textResponse(404, "no dcr");
      }
      if (urlStr === preRegistered.token_endpoint && init?.method === "POST") {
        const body = init.body as URLSearchParams;
        expect(body.get("client_id")).toBe(preRegistered.client_id);
        expect(body.get("client_secret")).toBe(preRegistered.client_secret);
        if (body.get("grant_type") === "authorization_code") {
          return jsonResponse(200, {
            access_token: "op-at-1",
            token_type: "Bearer",
            refresh_token: "op-rt-1",
            scope: "api_v3",
          });
        }
        return jsonResponse(200, {
          access_token: "op-at-2",
          token_type: "Bearer",
        });
      }
      return textResponse(404, "not found");
    });

    const init = await initiateUpstreamOAuthAuthorization({
      serverUrl,
      redirectUri: REDIRECT_URI,
      existingClientInformation: preRegistered,
      fetchImpl,
    });

    expect(dcrAttempted).toBe(false);
    expect(init.registeredNewClient).toBe(false);
    expect(init.clientInformation).toEqual(preRegistered);

    const authUrl = new URL(init.authorizationUrl);
    expect(authUrl.origin + authUrl.pathname).toBe(
      preRegistered.authorization_endpoint,
    );
    expect(authUrl.searchParams.get("client_id")).toBe(preRegistered.client_id);
    expect(authUrl.searchParams.get("scope")).toBe("api_v3");

    const legacyDiscover = vi.fn(async () => null);
    const discovered = await discoverMetadataForTokenEndpoint({
      serverUrl,
      clientInformation: init.clientInformation,
      legacyDiscover,
      contextLabel: "openproject-exchange",
      fetchImpl,
    });
    expect(legacyDiscover).toHaveBeenCalledOnce();

    const tokenEndpoint = resolveTokenEndpoint({
      clientInformation: init.clientInformation,
      discovered,
      serverUrl,
    });
    expect(tokenEndpoint).toBe(preRegistered.token_endpoint);

    const authMethod = resolveTokenEndpointAuthMethod({
      clientInformation: init.clientInformation,
      discovered,
      hasSecret: true,
    });
    expect(authMethod).toBe("client_secret_post");

    const tokens = await exchangeAuthorizationCode({
      tokenEndpoint,
      code: "op-auth-code",
      codeVerifier: init.codeVerifier,
      redirectUri: REDIRECT_URI,
      clientId: init.clientInformation.client_id,
      clientSecret: preRegistered.client_secret,
      authMethod,
      fetchImpl,
    });
    expect(tokens.access_token).toBe("op-at-1");

    const repos = await import("../../db/repositories");
    const { tryRefreshUpstreamTokens } = await import("./refresh-on-401");
    vi.mocked(
      repos.oauthSessionsRepository.findByMcpServerUuid,
    ).mockResolvedValue({
      mcp_server_uuid: "00000000-0000-0000-0000-0000000000cc",
      client_information: init.clientInformation,
      tokens,
      code_verifier: null,
    } as never);
    vi.mocked(repos.oauthSessionsRepository.upsert).mockResolvedValue(
      {} as never,
    );
    vi.spyOn(globalThis, "fetch").mockImplementation(fetchImpl);

    const refreshResult = await tryRefreshUpstreamTokens({
      uuid: "00000000-0000-0000-0000-0000000000cc",
      name: "OpenProject",
      url: serverUrl,
    });
    expect(refreshResult.status).toBe("refreshed");
    expect(refreshResult.tokens?.access_token).toBe("op-at-2");
    expect(refreshResult.tokens?.refresh_token).toBe("op-rt-1");
  });
});
