import { createHash } from "node:crypto";

import { StartOAuthAuthorizationRequestSchema } from "@repo/zod-types";
import { describe, expect, it, vi } from "vitest";

import {
  discoverMetadataForTokenEndpoint,
  discoverOAuthServerInfo,
  initiateUpstreamOAuthAuthorization,
  parseResourceMetadataUrlFromAuthenticateHeader,
  UpstreamAuthorizationInitError,
} from "./authorization-init";
import { resolveTokenEndpoint } from "./token-exchange";

type FetchImpl = typeof fetch;

const jsonResponse = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

const textResponse = (status: number, body: string): Response =>
  new Response(body, { status, headers: { "Content-Type": "text/plain" } });

describe("discoverOAuthServerInfo", () => {
  it("discovers RFC 9728 path-aware PRM and external authorization server metadata", async () => {
    const requestedUrls: string[] = [];
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      const urlStr = String(url);
      requestedUrls.push(urlStr);

      if (
        urlStr ===
        "https://mcp.provider.example/.well-known/oauth-protected-resource/v1/mcp"
      ) {
        return jsonResponse(200, {
          resource: "https://mcp.provider.example/v1/mcp",
          authorization_servers: ["https://auth.provider.example"],
          scopes_supported: ["openid", "profile"],
        });
      }
      if (
        urlStr ===
        "https://auth.provider.example/.well-known/oauth-authorization-server"
      ) {
        return jsonResponse(200, {
          issuer: "https://auth.provider.example",
          authorization_endpoint:
            "https://auth.provider.example/oauth2/authorize",
          token_endpoint: "https://auth.provider.example/oauth2/token",
          registration_endpoint:
            "https://register.provider.example/oauth2/register",
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
        });
      }
      return textResponse(404, "not found");
    });

    const info = await discoverOAuthServerInfo(
      "https://mcp.provider.example/v1/mcp",
      fetchImpl,
    );

    expect(requestedUrls).toEqual([
      "https://mcp.provider.example/.well-known/oauth-protected-resource/v1/mcp",
      "https://auth.provider.example/.well-known/oauth-authorization-server",
    ]);
    expect(info.authorizationServerUrl).toBe("https://auth.provider.example");
    expect(info.resourceMetadata?.resource).toBe(
      "https://mcp.provider.example/v1/mcp",
    );
    expect(info.authorizationServerMetadata?.registration_endpoint).toBe(
      "https://register.provider.example/oauth2/register",
    );
  });

  it("falls back to root PRM and OIDC discovery when path-aware PRM and RFC 8414 return 404", async () => {
    const requestedUrls: string[] = [];
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      const urlStr = String(url);
      requestedUrls.push(urlStr);

      if (
        urlStr ===
        "https://mcp.provider.example/.well-known/oauth-protected-resource"
      ) {
        return jsonResponse(200, {
          resource: "https://mcp.provider.example",
          authorization_servers: ["https://idp.example.com/tenant1"],
        });
      }
      if (
        urlStr ===
        "https://idp.example.com/tenant1/.well-known/openid-configuration"
      ) {
        return jsonResponse(200, {
          issuer: "https://idp.example.com/tenant1",
          authorization_endpoint: "https://idp.example.com/tenant1/authorize",
          token_endpoint: "https://idp.example.com/tenant1/token",
          registration_endpoint: "https://idp.example.com/tenant1/register",
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
        });
      }
      return textResponse(404, "not found");
    });

    const info = await discoverOAuthServerInfo(
      "https://mcp.provider.example/nested/mcp",
      fetchImpl,
    );

    expect(requestedUrls).toEqual([
      "https://mcp.provider.example/.well-known/oauth-protected-resource/nested/mcp",
      "https://mcp.provider.example/.well-known/oauth-protected-resource",
      "https://idp.example.com/.well-known/oauth-authorization-server/tenant1",
      "https://idp.example.com/.well-known/openid-configuration/tenant1",
      "https://idp.example.com/tenant1/.well-known/openid-configuration",
    ]);
    expect(info.authorizationServerMetadata?.authorization_endpoint).toBe(
      "https://idp.example.com/tenant1/authorize",
    );
  });

  it("throws UpstreamAuthorizationInitError on HTTP 5xx during discovery", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async () =>
      textResponse(503, "service unavailable"),
    );

    await expect(
      discoverOAuthServerInfo("https://mcp.provider.example/mcp", fetchImpl),
    ).rejects.toMatchObject({
      name: "UpstreamAuthorizationInitError",
      code: "discovery_failed",
      upstreamStatus: 503,
    });
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });

  it("falls back to the next PRM candidate when the first returns 503", async () => {
    const requestedUrls: string[] = [];
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      const urlStr = String(url);
      requestedUrls.push(urlStr);

      if (
        urlStr ===
        "https://mcp.provider.example/.well-known/oauth-protected-resource/v1/mcp"
      ) {
        return textResponse(503, "edge unavailable");
      }
      if (
        urlStr ===
        "https://mcp.provider.example/.well-known/oauth-protected-resource"
      ) {
        return jsonResponse(200, {
          resource: "https://mcp.provider.example/v1/mcp",
          authorization_servers: ["https://auth.provider.example"],
        });
      }
      if (
        urlStr ===
        "https://auth.provider.example/.well-known/oauth-authorization-server"
      ) {
        return jsonResponse(200, {
          issuer: "https://auth.provider.example",
          authorization_endpoint: "https://auth.provider.example/authorize",
          token_endpoint: "https://auth.provider.example/token",
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
        });
      }
      return textResponse(404, "not found");
    });

    const info = await discoverOAuthServerInfo(
      "https://mcp.provider.example/v1/mcp",
      fetchImpl,
    );

    expect(requestedUrls).toEqual([
      "https://mcp.provider.example/.well-known/oauth-protected-resource/v1/mcp",
      "https://mcp.provider.example/.well-known/oauth-protected-resource",
      "https://auth.provider.example/.well-known/oauth-authorization-server",
    ]);
    expect(info.authorizationServerMetadata?.token_endpoint).toBe(
      "https://auth.provider.example/token",
    );
  });

  it("falls back to OIDC metadata when RFC 8414 returns 503", async () => {
    const requestedUrls: string[] = [];
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      const urlStr = String(url);
      requestedUrls.push(urlStr);

      if (
        urlStr ===
        "https://mcp.provider.example/.well-known/oauth-protected-resource/mcp"
      ) {
        return jsonResponse(200, {
          resource: "https://mcp.provider.example/mcp",
          authorization_servers: ["https://auth.provider.example"],
        });
      }
      if (
        urlStr ===
        "https://auth.provider.example/.well-known/oauth-authorization-server"
      ) {
        return textResponse(503, "edge unavailable");
      }
      if (
        urlStr ===
        "https://auth.provider.example/.well-known/openid-configuration"
      ) {
        return jsonResponse(200, {
          issuer: "https://auth.provider.example",
          authorization_endpoint: "https://auth.provider.example/authorize",
          token_endpoint: "https://auth.provider.example/token",
        });
      }
      return textResponse(404, "not found");
    });

    const info = await discoverOAuthServerInfo(
      "https://mcp.provider.example/mcp",
      fetchImpl,
    );

    expect(requestedUrls).toEqual([
      "https://mcp.provider.example/.well-known/oauth-protected-resource/mcp",
      "https://auth.provider.example/.well-known/oauth-authorization-server",
      "https://auth.provider.example/.well-known/openid-configuration",
    ]);
    expect(info.authorizationServerMetadata?.token_endpoint).toBe(
      "https://auth.provider.example/token",
    );
  });

  it("prefers 5xx over 4xx when all PRM candidates fail", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      const urlStr = String(url);
      if (
        urlStr ===
        "https://mcp.provider.example/.well-known/oauth-protected-resource/v1/mcp"
      ) {
        return textResponse(503, "edge unavailable");
      }
      if (
        urlStr ===
        "https://mcp.provider.example/.well-known/oauth-protected-resource"
      ) {
        return textResponse(403, "forbidden");
      }
      return textResponse(404, "not found");
    });

    await expect(
      discoverOAuthServerInfo("https://mcp.provider.example/v1/mcp", fetchImpl),
    ).rejects.toMatchObject({
      name: "UpstreamAuthorizationInitError",
      code: "discovery_failed",
      upstreamStatus: 503,
    });
  });

  it("throws discovery_failed with 503 when all authorization server metadata candidates return 503", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      const urlStr = String(url);
      if (urlStr.includes("oauth-protected-resource")) {
        return jsonResponse(200, {
          resource: "https://mcp.provider.example/mcp",
          authorization_servers: ["https://auth.provider.example"],
        });
      }
      return textResponse(503, "edge unavailable");
    });

    await expect(
      discoverOAuthServerInfo("https://mcp.provider.example/mcp", fetchImpl),
    ).rejects.toMatchObject({
      name: "UpstreamAuthorizationInitError",
      code: "discovery_failed",
      upstreamStatus: 503,
    });
  });

  it("throws UpstreamAuthorizationInitError on malformed 2xx discovery JSON", async () => {
    const fetchImpl = vi.fn<FetchImpl>(
      async () => new Response("<html>broken</html>", { status: 200 }),
    );

    await expect(
      discoverOAuthServerInfo("https://mcp.provider.example/mcp", fetchImpl),
    ).rejects.toMatchObject({
      name: "UpstreamAuthorizationInitError",
      code: "discovery_malformed",
      upstreamStatus: 200,
    });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("tries hinted resourceMetadataUrl first and falls back to standard PRM candidates on 503/404", async () => {
    const requestedUrls: string[] = [];
    const customPrmUrl =
      "https://mcp.provider.example/custom/oauth-protected-resource.json";
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      const urlStr = String(url);
      requestedUrls.push(urlStr);

      if (urlStr === customPrmUrl) {
        return jsonResponse(200, {
          resource: "https://mcp.provider.example/v1/mcp",
          authorization_servers: ["https://auth.provider.example"],
        });
      }
      if (
        urlStr ===
        "https://auth.provider.example/.well-known/oauth-authorization-server"
      ) {
        return jsonResponse(200, {
          issuer: "https://auth.provider.example",
          authorization_endpoint: "https://auth.provider.example/authorize",
          token_endpoint: "https://auth.provider.example/token",
        });
      }
      return textResponse(404, "not found");
    });

    const info = await discoverOAuthServerInfo(
      "https://mcp.provider.example/v1/mcp",
      fetchImpl,
      { resourceMetadataUrl: customPrmUrl },
    );

    expect(requestedUrls).toEqual([
      customPrmUrl,
      "https://auth.provider.example/.well-known/oauth-authorization-server",
    ]);
    expect(info.authorizationServerMetadata?.token_endpoint).toBe(
      "https://auth.provider.example/token",
    );

    // Fallback when hinted URL returns 503
    requestedUrls.length = 0;
    const fallbackFetch = vi.fn<FetchImpl>(async (url) => {
      const urlStr = String(url);
      requestedUrls.push(urlStr);

      if (urlStr === customPrmUrl) {
        return textResponse(503, "hint unavailable");
      }
      if (
        urlStr ===
        "https://mcp.provider.example/.well-known/oauth-protected-resource/v1/mcp"
      ) {
        return jsonResponse(200, {
          resource: "https://mcp.provider.example/v1/mcp",
          authorization_servers: ["https://auth.provider.example"],
        });
      }
      if (
        urlStr ===
        "https://auth.provider.example/.well-known/oauth-authorization-server"
      ) {
        return jsonResponse(200, {
          issuer: "https://auth.provider.example",
          authorization_endpoint: "https://auth.provider.example/authorize",
          token_endpoint: "https://auth.provider.example/token",
        });
      }
      return textResponse(404, "not found");
    });

    await discoverOAuthServerInfo(
      "https://mcp.provider.example/v1/mcp",
      fallbackFetch,
      { resourceMetadataUrl: customPrmUrl },
    );

    expect(requestedUrls).toEqual([
      customPrmUrl,
      "https://mcp.provider.example/.well-known/oauth-protected-resource/v1/mcp",
      "https://auth.provider.example/.well-known/oauth-authorization-server",
    ]);
  });

  it("ignores invalid resourceMetadataUrl hints (non-HTTP, malformed, fragments including bare #)", async () => {
    for (const badHint of [
      "javascript:alert(1)",
      "ftp://mcp.provider.example/prm",
      "not-a-url",
      "https://mcp.provider.example/prm#frag",
      "https://mcp.provider.example/prm#",
    ]) {
      const requestedUrls: string[] = [];
      const fetchImpl = vi.fn<FetchImpl>(async (url) => {
        const urlStr = String(url);
        requestedUrls.push(urlStr);
        if (
          urlStr ===
          "https://mcp.provider.example/.well-known/oauth-protected-resource/v1/mcp"
        ) {
          return jsonResponse(200, {
            resource: "https://mcp.provider.example/v1/mcp",
            authorization_servers: ["https://auth.provider.example"],
          });
        }
        if (
          urlStr ===
          "https://auth.provider.example/.well-known/oauth-authorization-server"
        ) {
          return jsonResponse(200, {
            issuer: "https://auth.provider.example",
            authorization_endpoint: "https://auth.provider.example/authorize",
            token_endpoint: "https://auth.provider.example/token",
          });
        }
        return textResponse(404, "not found");
      });

      await discoverOAuthServerInfo(
        "https://mcp.provider.example/v1/mcp",
        fetchImpl,
        { resourceMetadataUrl: badHint },
      );

      expect(requestedUrls).toEqual([
        "https://mcp.provider.example/.well-known/oauth-protected-resource/v1/mcp",
        "https://auth.provider.example/.well-known/oauth-authorization-server",
      ]);
    }
  });
});

describe("parseResourceMetadataUrlFromAuthenticateHeader", () => {
  it("parses quoted and unquoted Bearer resource_metadata URLs", () => {
    expect(
      parseResourceMetadataUrlFromAuthenticateHeader(
        'Bearer realm="mcp", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/custom", scope="read"',
      ),
    ).toBe(
      "https://mcp.example.com/.well-known/oauth-protected-resource/custom",
    );

    expect(
      parseResourceMetadataUrlFromAuthenticateHeader(
        "Bearer resource_metadata=https://mcp.example.com/.well-known/prm, error=invalid_token",
      ),
    ).toBe("https://mcp.example.com/.well-known/prm");

    expect(
      parseResourceMetadataUrlFromAuthenticateHeader(
        'BEARER RESOURCE_METADATA = "http://localhost:8080/custom/prm?a=1,2"',
      ),
    ).toBe("http://localhost:8080/custom/prm?a=1,2");
  });

  it("ignores non-Bearer schemes, lookalike params, and quoted values from other params", () => {
    expect(
      parseResourceMetadataUrlFromAuthenticateHeader(
        'Basic realm="other", resource_metadata="https://evil.example/prm"',
      ),
    ).toBeNull();

    expect(
      parseResourceMetadataUrlFromAuthenticateHeader(
        'Bearer realm="a", Negotiate, resource_metadata="https://evil.example/prm"',
      ),
    ).toBeNull();

    expect(
      parseResourceMetadataUrlFromAuthenticateHeader(
        'Bearer my_resource_metadata="https://evil.example/prm"',
      ),
    ).toBeNull();

    expect(
      parseResourceMetadataUrlFromAuthenticateHeader(
        'Bearer error_description="see resource_metadata=\\"https://evil.example/prm\\"", resource_metadata="https://good.example/prm"',
      ),
    ).toBe("https://good.example/prm");

    expect(
      parseResourceMetadataUrlFromAuthenticateHeader(
        'Negotiate, Bearer realm="mcp", resource_metadata="https://good.example/prm"',
      ),
    ).toBe("https://good.example/prm");
  });

  it("rejects malformed, non-HTTP(S), and fragment URLs (including bare #)", () => {
    for (const header of [
      null,
      undefined,
      "",
      'Bearer realm="mcp"',
      'Bearer resource_metadata="javascript:alert(1)"',
      'Bearer resource_metadata="ftp://mcp.example.com/prm"',
      'Bearer resource_metadata="not-a-url"',
      'Bearer resource_metadata="https://mcp.example.com/prm#section"',
      'Bearer resource_metadata="https://mcp.example.com/prm#"',
      "Bearer resource_metadata=https://mcp.example.com/prm#",
      'Bearer resource_metadata="https://mcp.example.com/prm',
      'Bearer resource_metadata="https://mcp.example.com/prm" trailing',
      "Bearer resource_metadata=https://mcp.example.com/prm extra",
    ]) {
      expect(parseResourceMetadataUrlFromAuthenticateHeader(header)).toBeNull();
    }
  });
});

describe("initiateUpstreamOAuthAuthorization", () => {
  const REDIRECT_URI = "https://metamcp.example.com/fe-oauth/callback";

  it("performs server-side PRM + AS discovery + cross-host DCR and builds PKCE S256 authorization_url", async () => {
    let dcrRequestBody: Record<string, unknown> | null = null;
    let dcrTargetUrl = "";

    const fetchImpl = vi.fn<FetchImpl>(async (url, init) => {
      const urlStr = String(url);
      if (
        urlStr ===
        "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
      ) {
        return jsonResponse(200, {
          resource: "https://mcp.example.com/mcp",
          authorization_servers: ["https://auth.example.com"],
          scopes_supported: ["openid", "offline_access"],
        });
      }
      if (
        urlStr ===
        "https://auth.example.com/.well-known/oauth-authorization-server"
      ) {
        return jsonResponse(200, {
          issuer: "https://auth.example.com",
          authorization_endpoint: "https://auth.example.com/oauth2/authorize",
          token_endpoint: "https://auth.example.com/oauth2/token",
          registration_endpoint: "https://dcr.other-host.example/register",
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
        });
      }
      if (urlStr === "https://dcr.other-host.example/register") {
        dcrTargetUrl = urlStr;
        expect(init?.method).toBe("POST");
        dcrRequestBody = JSON.parse(String(init?.body)) as Record<
          string,
          unknown
        >;
        return jsonResponse(201, {
          client_id: "dcr-client-123",
          client_id_issued_at: 1700000000,
          token_endpoint_auth_method: "none",
        });
      }
      return textResponse(404, "not found");
    });

    const result = await initiateUpstreamOAuthAuthorization({
      serverUrl: "https://mcp.example.com/mcp",
      redirectUri: REDIRECT_URI,
      existingClientInformation: null,
      fetchImpl,
    });

    expect(dcrTargetUrl).toBe("https://dcr.other-host.example/register");
    expect(dcrRequestBody).toEqual({
      redirect_uris: [REDIRECT_URI],
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      client_name: "MetaMCP",
      client_uri: "https://github.com/metatool-ai/metamcp",
      scope: "openid offline_access",
    });

    expect(result.registeredNewClient).toBe(true);
    expect(result.clientInformation).toMatchObject({
      client_id: "dcr-client-123",
      issuer: "https://auth.example.com",
    });

    // Verify PKCE S256 & state entropy
    expect(result.codeVerifier.length).toBeGreaterThanOrEqual(43);
    expect(result.expectedState.length).toBeGreaterThanOrEqual(22);
    expect(result.expectedState).toMatch(/^[A-Za-z0-9_-]+$/);

    const expectedChallenge = createHash("sha256")
      .update(result.codeVerifier)
      .digest("base64url");

    const authUrl = new URL(result.authorizationUrl);
    expect(authUrl.origin + authUrl.pathname).toBe(
      "https://auth.example.com/oauth2/authorize",
    );
    expect(authUrl.searchParams.get("response_type")).toBe("code");
    expect(authUrl.searchParams.get("client_id")).toBe("dcr-client-123");
    expect(authUrl.searchParams.get("code_challenge")).toBe(expectedChallenge);
    expect(authUrl.searchParams.get("code_challenge_method")).toBe("S256");
    expect(authUrl.searchParams.get("redirect_uri")).toBe(REDIRECT_URI);
    expect(authUrl.searchParams.get("state")).toBe(result.expectedState);
    expect(authUrl.searchParams.get("scope")).toBe("openid offline_access");
    expect(authUrl.searchParams.get("prompt")).toBe("consent");
    expect(authUrl.searchParams.get("resource")).toBe(
      "https://mcp.example.com/mcp",
    );
  });

  it("reuses a pre-registered client (without issuer) and skips DCR", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async () =>
      textResponse(404, "not found"),
    );

    const preRegistered = {
      client_id: "3MVG9.PreReg",
      client_secret: "shh",
      scope: "api refresh_token",
      authorization_endpoint:
        "https://login.salesforce.com/services/oauth2/authorize",
      token_endpoint: "https://login.salesforce.com/services/oauth2/token",
      token_endpoint_auth_method: "client_secret_post",
    };

    const result = await initiateUpstreamOAuthAuthorization({
      serverUrl: "https://api.salesforce.com/mcp",
      redirectUri: REDIRECT_URI,
      existingClientInformation: preRegistered,
      fetchImpl,
    });

    expect(result.registeredNewClient).toBe(false);
    expect(result.clientInformation).toEqual(preRegistered);
    // Verify no POST (DCR) was attempted
    const postCalls = fetchImpl.mock.calls.filter(
      ([, init]) => init?.method === "POST",
    );
    expect(postCalls).toHaveLength(0);

    const authUrl = new URL(result.authorizationUrl);
    expect(authUrl.origin + authUrl.pathname).toBe(
      "https://login.salesforce.com/services/oauth2/authorize",
    );
    expect(authUrl.searchParams.get("client_id")).toBe("3MVG9.PreReg");
    expect(authUrl.searchParams.get("scope")).toBe("api refresh_token");
    expect(authUrl.searchParams.get("prompt")).toBeNull();
    expect(authUrl.searchParams.get("resource")).toBeNull();
  });

  it("reuses a previously DCR-registered client when issuer matches (ignoring trailing slash)", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      const urlStr = String(url);
      if (
        urlStr ===
        "https://mcp.example.com/.well-known/oauth-authorization-server"
      ) {
        return jsonResponse(200, {
          issuer: "https://mcp.example.com",
          authorization_endpoint: "https://mcp.example.com/authorize",
          token_endpoint: "https://mcp.example.com/token",
          registration_endpoint: "https://mcp.example.com/register",
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
        });
      }
      return textResponse(404, "not found");
    });

    const result = await initiateUpstreamOAuthAuthorization({
      serverUrl: "https://mcp.example.com/mcp",
      redirectUri: REDIRECT_URI,
      existingClientInformation: {
        client_id: "cached-dcr-id",
        issuer: "https://mcp.example.com/",
      },
      fetchImpl,
    });

    expect(result.registeredNewClient).toBe(false);
    expect(result.clientInformation.client_id).toBe("cached-dcr-id");
    expect(
      fetchImpl.mock.calls.filter(([, init]) => init?.method === "POST"),
    ).toHaveLength(0);
  });

  it("re-registers via DCR when stored client issuer does not match discovered issuer", async () => {
    let dcrCalled = false;
    const fetchImpl = vi.fn<FetchImpl>(async (url, init) => {
      const urlStr = String(url);
      if (
        urlStr ===
        "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
      ) {
        return jsonResponse(200, {
          resource: "https://mcp.example.com/mcp",
          authorization_servers: ["https://new-auth.example.com"],
        });
      }
      if (
        urlStr ===
        "https://new-auth.example.com/.well-known/oauth-authorization-server"
      ) {
        return jsonResponse(200, {
          issuer: "https://new-auth.example.com",
          authorization_endpoint: "https://new-auth.example.com/authorize",
          token_endpoint: "https://new-auth.example.com/token",
          registration_endpoint: "https://new-auth.example.com/register",
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
        });
      }
      if (
        urlStr === "https://new-auth.example.com/register" &&
        init?.method === "POST"
      ) {
        dcrCalled = true;
        return jsonResponse(201, { client_id: "fresh-client-id" });
      }
      return textResponse(404, "not found");
    });

    const result = await initiateUpstreamOAuthAuthorization({
      serverUrl: "https://mcp.example.com/mcp",
      redirectUri: REDIRECT_URI,
      existingClientInformation: {
        client_id: "stale-client-id",
        issuer: "https://old-auth.example.com",
      },
      fetchImpl,
    });

    expect(dcrCalled).toBe(true);
    expect(result.registeredNewClient).toBe(true);
    expect(result.clientInformation).toMatchObject({
      client_id: "fresh-client-id",
      issuer: "https://new-auth.example.com",
    });
  });

  it("throws dcr_not_supported when server has no registration_endpoint and no stored client", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      if (
        String(url) ===
        "https://mcp.example.com/.well-known/oauth-authorization-server"
      ) {
        return jsonResponse(200, {
          issuer: "https://mcp.example.com",
          authorization_endpoint: "https://mcp.example.com/authorize",
          token_endpoint: "https://mcp.example.com/token",
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
        });
      }
      return textResponse(404, "not found");
    });

    await expect(
      initiateUpstreamOAuthAuthorization({
        serverUrl: "https://mcp.example.com/mcp",
        redirectUri: REDIRECT_URI,
        existingClientInformation: null,
        fetchImpl,
      }),
    ).rejects.toMatchObject({
      name: "UpstreamAuthorizationInitError",
      code: "dcr_not_supported",
    });
  });

  it("surfaces upstream HTTP 4xx OAuth error envelope from DCR", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async (url, init) => {
      const urlStr = String(url);
      if (
        urlStr ===
        "https://mcp.example.com/.well-known/oauth-authorization-server"
      ) {
        return jsonResponse(200, {
          issuer: "https://mcp.example.com",
          authorization_endpoint: "https://mcp.example.com/authorize",
          registration_endpoint: "https://mcp.example.com/register",
          response_types_supported: ["code"],
        });
      }
      if (
        urlStr === "https://mcp.example.com/register" &&
        init?.method === "POST"
      ) {
        return jsonResponse(400, {
          error: "invalid_redirect_uri",
          error_description: "redirect_uri is not allowed",
        });
      }
      return textResponse(404, "not found");
    });

    await expect(
      initiateUpstreamOAuthAuthorization({
        serverUrl: "https://mcp.example.com/mcp",
        redirectUri: REDIRECT_URI,
        existingClientInformation: null,
        fetchImpl,
      }),
    ).rejects.toSatisfy((err: unknown) => {
      return (
        err instanceof UpstreamAuthorizationInitError &&
        err.code === "invalid_redirect_uri" &&
        err.upstreamStatus === 400 &&
        err.message.includes("redirect_uri is not allowed")
      );
    });
  });

  it("rejects authorization servers that do not support code response type or S256 PKCE", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      if (
        String(url) ===
        "https://mcp.example.com/.well-known/oauth-authorization-server"
      ) {
        return jsonResponse(200, {
          issuer: "https://mcp.example.com",
          authorization_endpoint: "https://mcp.example.com/authorize",
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["plain"],
        });
      }
      return textResponse(404, "not found");
    });

    await expect(
      initiateUpstreamOAuthAuthorization({
        serverUrl: "https://mcp.example.com/mcp",
        redirectUri: REDIRECT_URI,
        existingClientInformation: { client_id: "pre-reg" },
        fetchImpl,
      }),
    ).rejects.toMatchObject({
      name: "UpstreamAuthorizationInitError",
      code: "incompatible_auth_server",
    });
  });

  it("rejects non-HTTP(S) authorization_endpoint to prevent redirect injection", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      if (
        String(url) ===
        "https://mcp.example.com/.well-known/oauth-authorization-server"
      ) {
        return jsonResponse(200, {
          issuer: "https://mcp.example.com",
          authorization_endpoint: "javascript:alert(1)",
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
        });
      }
      return textResponse(404, "not found");
    });

    await expect(
      initiateUpstreamOAuthAuthorization({
        serverUrl: "https://mcp.example.com/mcp",
        redirectUri: REDIRECT_URI,
        existingClientInformation: { client_id: "pre-reg" },
        fetchImpl,
      }),
    ).rejects.toMatchObject({
      name: "UpstreamAuthorizationInitError",
      code: "discovery_malformed",
    });
  });

  it("rejects PRM whose resource does not match the MCP server origin", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      if (
        String(url) ===
        "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
      ) {
        return jsonResponse(200, {
          resource: "https://evil.other-origin.example/mcp",
          authorization_servers: ["https://auth.example.com"],
        });
      }
      if (
        String(url) ===
        "https://auth.example.com/.well-known/oauth-authorization-server"
      ) {
        return jsonResponse(200, {
          issuer: "https://auth.example.com",
          authorization_endpoint: "https://auth.example.com/authorize",
          response_types_supported: ["code"],
        });
      }
      return textResponse(404, "not found");
    });

    await expect(
      initiateUpstreamOAuthAuthorization({
        serverUrl: "https://mcp.example.com/mcp",
        redirectUri: REDIRECT_URI,
        existingClientInformation: { client_id: "pre-reg" },
        fetchImpl,
      }),
    ).rejects.toMatchObject({
      name: "UpstreamAuthorizationInitError",
      code: "invalid_resource_metadata",
    });
  });

  it("rejects unexpected URL fields in StartOAuthAuthorizationRequestSchema", () => {
    const mcp_server_uuid = "123e4567-e89b-42d3-a456-426614174000";
    expect(
      StartOAuthAuthorizationRequestSchema.safeParse({ mcp_server_uuid })
        .success,
    ).toBe(true);
    expect(
      StartOAuthAuthorizationRequestSchema.safeParse({
        mcp_server_uuid,
        serverUrl: "https://attacker.example/mcp",
      }).success,
    ).toBe(false);
  });

  it("retains a PRM 403 error instead of silently swallowing it", async () => {
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      const status = String(url).includes("oauth-protected-resource")
        ? 403
        : 404;
      return textResponse(status, "forbidden");
    });

    await expect(
      initiateUpstreamOAuthAuthorization({
        serverUrl: "https://mcp.example.com/v1/mcp",
        redirectUri: REDIRECT_URI,
        existingClientInformation: { client_id: "pre-reg" },
        fetchImpl,
      }),
    ).rejects.toMatchObject({
      name: "UpstreamAuthorizationInitError",
      code: "discovery_failed",
      upstreamStatus: 403,
    });
  });

  it.each(["#fragment", "#"])(
    "rejects a fragment component (%s) in an RFC 8707 resource indicator",
    async (fragment) => {
      const fetchImpl = vi.fn<FetchImpl>(async (url) => {
        if (String(url).includes("oauth-protected-resource")) {
          return jsonResponse(200, {
            resource: `https://mcp.example.com/v1/mcp${fragment}`,
            authorization_servers: ["https://auth.example.com"],
          });
        }
        return jsonResponse(200, {
          issuer: "https://auth.example.com",
          authorization_endpoint: "https://auth.example.com/authorize",
          token_endpoint: "https://auth.example.com/token",
          response_types_supported: ["code"],
        });
      });

      await expect(
        initiateUpstreamOAuthAuthorization({
          serverUrl: "https://mcp.example.com/v1/mcp",
          redirectUri: REDIRECT_URI,
          existingClientInformation: { client_id: "pre-reg" },
          fetchImpl,
        }),
      ).rejects.toMatchObject({
        name: "UpstreamAuthorizationInitError",
        code: "invalid_resource_metadata",
      });
    },
  );

  it("forwards resourceMetadataUrl option during initiateUpstreamOAuthAuthorization", async () => {
    const requestedUrls: string[] = [];
    const customPrmUrl = "https://mcp.example.com/custom-prm.json";
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      const urlStr = String(url);
      requestedUrls.push(urlStr);
      if (urlStr === customPrmUrl) {
        return jsonResponse(200, {
          resource: "https://mcp.example.com/v1/mcp",
          authorization_servers: ["https://auth.example.com"],
        });
      }
      if (
        urlStr ===
        "https://auth.example.com/.well-known/oauth-authorization-server"
      ) {
        return jsonResponse(200, {
          issuer: "https://auth.example.com",
          authorization_endpoint: "https://auth.example.com/authorize",
          token_endpoint: "https://auth.example.com/token",
          response_types_supported: ["code"],
          code_challenge_methods_supported: ["S256"],
        });
      }
      return textResponse(404, "not found");
    });

    const result = await initiateUpstreamOAuthAuthorization({
      serverUrl: "https://mcp.example.com/v1/mcp",
      redirectUri: REDIRECT_URI,
      existingClientInformation: { client_id: "pre-reg" },
      resourceMetadataUrl: customPrmUrl,
      fetchImpl,
    });

    expect(requestedUrls[0]).toBe(customPrmUrl);
    expect(new URL(result.authorizationUrl).searchParams.get("resource")).toBe(
      "https://mcp.example.com/v1/mcp",
    );
  });

  it("prefers external PRM authorization server over legacy root AS metadata during token discovery", async () => {
    const serverUrl = "https://mcp.example.com/v1/mcp";
    const issuer = "https://issuer.example.com";
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      if (String(url).includes("oauth-protected-resource")) {
        return jsonResponse(200, {
          resource: serverUrl,
          authorization_servers: [issuer],
        });
      }
      return jsonResponse(200, {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        response_types_supported: ["code"],
      });
    });

    const { clientInformation } = await initiateUpstreamOAuthAuthorization({
      serverUrl,
      redirectUri: REDIRECT_URI,
      existingClientInformation: { client_id: "pre-reg" },
      fetchImpl,
    });

    const discovered = await discoverMetadataForTokenEndpoint({
      serverUrl,
      clientInformation,
      legacyDiscover: async () => ({
        token_endpoint: "https://mcp.example.com/legacy-token",
      }),
      contextLabel: "test",
      fetchImpl,
    });

    expect(
      resolveTokenEndpoint({ clientInformation, discovered, serverUrl }),
    ).toBe(`${issuer}/token`);
  });

  it("falls back to root PRM during token discovery when path-aware PRM returns 503", async () => {
    const serverUrl = "https://mcp.example.com/v1/mcp";
    const issuer = "https://auth.example.com";
    const fetchImpl = vi.fn<FetchImpl>(async (url) => {
      const urlStr = String(url);
      if (
        urlStr ===
        "https://mcp.example.com/.well-known/oauth-protected-resource/v1/mcp"
      ) {
        return textResponse(503, "edge unavailable");
      }
      if (
        urlStr ===
        "https://mcp.example.com/.well-known/oauth-protected-resource"
      ) {
        return jsonResponse(200, {
          resource: serverUrl,
          authorization_servers: [issuer],
        });
      }
      if (urlStr === `${issuer}/.well-known/oauth-authorization-server`) {
        return jsonResponse(200, {
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/oauth/token`,
        });
      }
      return textResponse(404, "not found");
    });

    const discovered = await discoverMetadataForTokenEndpoint({
      serverUrl,
      clientInformation: { client_id: "dcr-client" },
      legacyDiscover: async () => ({
        token_endpoint: "https://mcp.example.com/legacy-token",
      }),
      contextLabel: "test-503-fallback",
      fetchImpl,
    });

    expect(
      resolveTokenEndpoint({
        clientInformation: { client_id: "dcr-client" },
        discovered,
        serverUrl,
      }),
    ).toBe(`${issuer}/oauth/token`);
  });
});
