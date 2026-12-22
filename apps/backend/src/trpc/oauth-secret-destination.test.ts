import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// Where do OAuth secrets end up? These tests drive the real start / exchange /
// refresh code against a simulated MCP server and an external authorization
// server, and assert on every request that carries a secret. The session store
// is an in-memory stand-in for the repository.
const store = vi.hoisted(() => ({
  session: undefined as Record<string, unknown> | undefined,
}));
const logLines = vi.hoisted(() => [] as string[]);

vi.mock("../db/repositories", () => ({
  oauthSessionsRepository: {
    findByMcpServerUuid: vi.fn(async () => store.session),
    upsert: vi.fn(async (input: Record<string, unknown>) => {
      store.session = { ...(store.session ?? {}), ...input };
      return store.session;
    }),
    clearExpectedState: vi.fn(async () => {
      store.session = { ...store.session, expected_state: null };
      return store.session;
    }),
  },
  mcpServersRepository: { findByUuid: vi.fn() },
  namespaceMappingsRepository: {
    findNamespacesByServerUuid: vi.fn(async () => []),
  },
}));
vi.mock("../lib/metamcp/mcp-server-pool", () => ({
  mcpServerPool: { invalidateIdleSession: vi.fn(async () => undefined) },
}));
vi.mock("../lib/metamcp/metamcp-server-pool", () => ({
  metaMcpServerPool: {
    invalidateIdleServers: vi.fn(async () => undefined),
    invalidateOpenApiSessions: vi.fn(async () => undefined),
  },
}));
vi.mock("../lib/metamcp/metamcp-middleware/tool-overrides.functional", () => ({
  clearOverrideCache: vi.fn(),
}));
vi.mock("../lib/metamcp/utils", () => ({
  convertDbServerToParams: vi.fn(async () => null),
}));
vi.mock("../utils/logger", async () => {
  const { format } = await import("node:util");
  const record = (...args: unknown[]) => {
    logLines.push(format(...args));
  };
  return {
    default: { info: record, warn: record, error: record, debug: record },
  };
});

const SERVER_UUID = "00000000-0000-4000-8000-000000000abc";
const USER_ID = "user-1";
const MCP = "https://mcp.example.com";
const AS = "https://auth.example.org";
const API_KEY = "SECRET_QUERY_KEY";
const ORIGINAL_APP_URL = process.env.APP_URL;

type Reply = Response | Error;
const json = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
const text = (status: number, body = ""): Response =>
  new Response(body, { status });

const PRM = {
  resource: `${MCP}/mcp`,
  authorization_servers: [AS],
  scopes_supported: ["read"],
};
const AS_METADATA = {
  issuer: AS,
  authorization_endpoint: `${AS}/authorize`,
  token_endpoint: `${AS}/oauth/token`,
  registration_endpoint: `${AS}/register`,
  response_types_supported: ["code"],
  code_challenge_methods_supported: ["S256"],
  scopes_supported: ["read", "write", "admin:all"],
  token_endpoint_auth_methods_supported: ["client_secret_basic"],
};

interface World {
  prm: () => Reply;
  asMetadata: () => Reply;
  mcpRootMetadata: () => Reply;
}

describe("OAuth secrets only reach the authorization server", () => {
  let world: World;
  let posts: { url: string; body: URLSearchParams; authorization: string }[];
  let registrations: Record<string, unknown>[];
  let serverUrl: string;

  beforeEach(async () => {
    process.env.APP_URL = "https://metamcp.example.net";
    vi.clearAllMocks();
    logLines.length = 0;
    store.session = undefined;
    posts = [];
    registrations = [];
    serverUrl = `${MCP}/mcp`;
    world = {
      prm: () => json(200, PRM),
      asMetadata: () => json(200, AS_METADATA),
      mcpRootMetadata: () => text(404),
    };

    const { mcpServersRepository } = await import("../db/repositories");
    vi.mocked(mcpServersRepository.findByUuid).mockImplementation(
      async () =>
        ({
          uuid: SERVER_UUID,
          name: "srv",
          type: "STREAMABLE_HTTP",
          url: serverUrl,
          user_id: USER_ID,
        }) as never,
    );

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = new URL(String(input));
      const reply = (r: Reply): Response => {
        if (r instanceof Error) throw r;
        return r;
      };
      if (init?.method === "POST") {
        if (url.href === AS_METADATA.registration_endpoint) {
          registrations.push(JSON.parse(String(init.body)));
          return json(201, {
            client_id: "dcr-client",
            client_secret: "dcr-secret",
            // Many servers echo every scope the client may ever request.
            scope: "read write admin:all",
          });
        }
        posts.push({
          url: url.href,
          body: init.body as URLSearchParams,
          authorization: new Headers(init.headers).get("authorization") ?? "",
        });
        return json(200, {
          access_token: `AT_${posts.length}`,
          token_type: "Bearer",
          refresh_token: `RT_${posts.length}`,
        });
      }
      if (url.pathname.startsWith("/.well-known/oauth-protected-resource")) {
        return reply(world.prm());
      }
      if (url.origin === AS) return reply(world.asMetadata());
      if (url.pathname === "/.well-known/oauth-authorization-server") {
        return reply(world.mcpRootMetadata());
      }
      return text(404);
    });
  });

  afterEach(() => {
    process.env.APP_URL = ORIGINAL_APP_URL;
    vi.restoreAllMocks();
  });

  const impl = async () => (await import("./oauth.impl")).oauthImplementations;
  const start = async () =>
    (await impl()).startAuthorization(
      { mcp_server_uuid: SERVER_UUID },
      USER_ID,
    );
  const exchange = async () =>
    (await impl()).exchangeToken(
      {
        mcp_server_uuid: SERVER_UUID,
        code: "CODE",
        state: store.session?.expected_state as string,
      },
      USER_ID,
    );
  const refresh = async () =>
    (await impl()).refreshToken({ mcp_server_uuid: SERVER_UUID }, USER_ID);

  // A row written before issuer/token_endpoint were stored.
  const legacySession = (clientInformation: Record<string, unknown> = {}) => {
    store.session = {
      mcp_server_uuid: SERVER_UUID,
      client_information: {
        client_id: "legacy-client",
        client_secret: "legacy-secret",
        ...clientInformation,
      },
      tokens: {
        access_token: "AT_legacy",
        token_type: "Bearer",
        refresh_token: "RT_legacy",
      },
      code_verifier: "VERIFIER_legacy",
      expected_state: null,
      authorization_server: null,
    };
  };

  const failures: [string, () => Reply][] = [
    ["HTTP 503", () => text(503)],
    ["a network error", () => new TypeError("fetch failed")],
  ];

  it.each(failures)(
    "exchanges and refreshes against the AS recorded at start when resource metadata fails with %s",
    async (_label, failure) => {
      expect(await start()).toMatchObject({ success: true });
      world.prm = failure;

      expect(await exchange()).toMatchObject({ success: true });
      expect(await refresh()).toMatchObject({ success: true });

      expect(posts.map((p) => [p.url, p.body.get("grant_type")])).toEqual([
        [AS_METADATA.token_endpoint, "authorization_code"],
        [AS_METADATA.token_endpoint, "refresh_token"],
      ]);
      // The auth method advertised by the AS is remembered as well.
      expect(posts.every((p) => p.authorization.startsWith("Basic "))).toBe(
        true,
      );
    },
  );

  it.each(failures)(
    "never sends secrets of a legacy session anywhere when resource metadata fails with %s",
    async (_label, failure) => {
      legacySession();
      world.prm = failure;
      // The MCP server may also answer the pre-RFC 9728 root document; a
      // failed lookup must not be read as "there is no resource metadata".
      world.mcpRootMetadata = () =>
        json(200, { issuer: MCP, token_endpoint: `${MCP}/token` });

      expect(await refresh()).toMatchObject({
        success: false,
        error: "discovery_failed",
      });
      expect(await exchange()).toMatchObject({
        success: false,
        error: "discovery_failed",
      });
      expect(posts).toEqual([]);
      // The session survives a transient failure.
      expect(store.session?.tokens).toMatchObject({
        refresh_token: "RT_legacy",
      });
    },
  );

  it("fails instead of guessing <server>/token when nothing publishes a token endpoint", async () => {
    legacySession();
    world.prm = () => text(404);

    expect(await refresh()).toMatchObject({
      success: false,
      error: "token_endpoint_unknown",
    });
    expect(await exchange()).toMatchObject({
      success: false,
      error: "token_endpoint_unknown",
    });
    expect(posts).toEqual([]);
  });

  it("fails when the advertised AS has no metadata instead of falling back to the MCP server", async () => {
    legacySession();
    world.asMetadata = () => text(404);
    world.mcpRootMetadata = () =>
      json(200, { issuer: MCP, token_endpoint: `${MCP}/token` });

    expect(await refresh()).toMatchObject({ success: false });
    expect(posts).toEqual([]);
  });

  it("refuses a discovered AS other than the one that issued the legacy client", async () => {
    legacySession({ issuer: "https://original-as.example" });

    expect(await refresh()).toMatchObject({
      success: false,
      error: "issuer_mismatch",
    });
    expect(posts).toEqual([]);
  });

  it("upgrades a legacy session on its first healthy refresh", async () => {
    legacySession();
    expect(await refresh()).toMatchObject({ success: true });
    expect(store.session?.authorization_server).toMatchObject({
      issuer: AS,
      token_endpoint: AS_METADATA.token_endpoint,
    });

    world.prm = () => text(503);
    expect(await refresh()).toMatchObject({ success: true });
    expect(posts.map((p) => p.url)).toEqual([
      AS_METADATA.token_endpoint,
      AS_METADATA.token_endpoint,
    ]);
  });

  it("still supports servers that only publish AS metadata on their own origin", async () => {
    world.prm = () => text(404);
    world.mcpRootMetadata = () =>
      json(200, {
        ...AS_METADATA,
        issuer: MCP,
        token_endpoint: `${MCP}/custom/token`,
      });

    legacySession();
    expect(await refresh()).toMatchObject({ success: true });
    expect(posts.map((p) => p.url)).toEqual([`${MCP}/custom/token`]);
  });

  it("does not send the consent redirect when no token endpoint is known", async () => {
    store.session = {
      client_information: { client_id: "pre-registered" },
      tokens: null,
    };
    world.prm = () => text(404);
    expect(await start()).toMatchObject({
      success: false,
      error: "token_endpoint_unknown",
    });
  });

  it("does not offer an old refresh token to a new authorization server", async () => {
    await start();
    await exchange();
    posts.length = 0;

    const NEW_AS = "https://new-auth.example.org";
    world.prm = () => json(200, { ...PRM, authorization_servers: [NEW_AS] });
    const fetchImpl = vi.mocked(globalThis.fetch).getMockImplementation();
    if (!fetchImpl) throw new Error("expected the simulated network");
    vi.mocked(globalThis.fetch).mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.startsWith(`${NEW_AS}/.well-known/`)) {
        return json(200, {
          ...AS_METADATA,
          issuer: NEW_AS,
          token_endpoint: `${NEW_AS}/token`,
        });
      }
      return fetchImpl(input, init);
    });

    expect(await start()).toMatchObject({ success: true });
    // Background refresh before the user finishes the new consent.
    expect(await refresh()).toMatchObject({
      success: false,
      error: "no_refresh_token",
    });
    expect(posts).toEqual([]);
  });

  describe("when the pre-registered client is edited", () => {
    const CLIENT = {
      client_id: "client-a",
      client_secret: "secret-a",
      token_endpoint_auth_method: "client_secret_post" as const,
    };
    const NEW_ENDPOINT = "https://new-auth.example.org/token";

    const authorizedSession = (tokenEndpoint?: string) => {
      legacySession({
        ...CLIENT,
        ...(tokenEndpoint && { token_endpoint: tokenEndpoint }),
      });
      store.session = {
        ...store.session,
        authorization_server: {
          issuer: AS,
          token_endpoint: AS_METADATA.token_endpoint,
        },
      };
    };
    const editClient = async (changes: Record<string, string>) => {
      const { persistPreRegisteredOAuthClient } =
        await import("./pre-registered-oauth");
      const { oauthSessionsRepository } = await import("../db/repositories");
      await persistPreRegisteredOAuthClient(
        SERVER_UUID,
        { ...CLIENT, ...changes },
        oauthSessionsRepository,
      );
    };

    it.each([
      ["another client", undefined, { client_id: "client-b" }],
      [
        "another client and endpoint",
        AS_METADATA.token_endpoint,
        { client_id: "client-b", token_endpoint: NEW_ENDPOINT },
      ],
      [
        "another endpoint",
        AS_METADATA.token_endpoint,
        { token_endpoint: NEW_ENDPOINT },
      ],
      [
        "an endpoint other than the recorded one",
        undefined,
        { token_endpoint: NEW_ENDPOINT },
      ],
      ["the endpoint removed", "https://old-auth.example.org/token", {}],
    ])(
      "does not send the old refresh token with %s",
      async (_label, previousEndpoint, changes) => {
        authorizedSession(previousEndpoint);
        await editClient(changes as Record<string, string>);

        expect(await refresh()).toMatchObject({
          success: false,
          error: "no_refresh_token",
        });
        expect(posts).toEqual([]);
        expect(store.session?.authorization_server).toBeNull();
        // It only goes to the MCP server and may still be valid.
        expect(store.session?.tokens).toMatchObject({
          access_token: "AT_legacy",
        });
      },
    );

    it.each([
      ["the secret", { client_secret: "rotated" }],
      ["the scope", { scope: "read" }],
      [
        "the endpoint, spelled out as recorded",
        { token_endpoint: AS_METADATA.token_endpoint },
      ],
    ])("keeps the session when only %s changes", async (_label, changes) => {
      authorizedSession();
      await editClient(changes as Record<string, string>);
      // The recorded server is still valid, so no discovery is needed.
      world.prm = () => text(503);

      expect(await refresh()).toMatchObject({ success: true });
      expect(posts.map((p) => [p.url, p.body.get("refresh_token")])).toEqual([
        [AS_METADATA.token_endpoint, "RT_legacy"],
      ]);
    });
  });

  it("forgets the recorded AS when the browser writes its own flow", async () => {
    await start();
    await (
      await impl()
    ).upsert(
      { mcp_server_uuid: SERVER_UUID, code_verifier: "from-browser" },
      USER_ID,
    );
    expect(store.session?.authorization_server).toBeNull();
  });

  it("sends the resource indicator in the exchange and in the refresh", async () => {
    await start();
    await exchange();
    await refresh();
    expect(posts.map((p) => p.body.get("resource"))).toEqual([
      PRM.resource,
      PRM.resource,
    ]);
  });

  describe("scopes", () => {
    const requestedScope = async () => {
      const result = await start();
      if (!result.success) throw new Error("expected success");
      return new URL(result.authorization_url).searchParams.get("scope");
    };

    it("requests the scopes published by the resource", async () => {
      expect(await requestedScope()).toBe("read");
      expect(registrations[0]?.scope).toBe("read");
    });

    it("requests none when the resource publishes none, on first use and on client reuse", async () => {
      world.prm = () => json(200, { ...PRM, scopes_supported: undefined });
      expect(await requestedScope()).toBeNull();
      expect(registrations[0]).not.toHaveProperty("scope");
      expect(await requestedScope()).toBeNull();
    });

    it("keeps the scope configured by the user", async () => {
      store.session = {
        client_information: { client_id: "pre-registered", scope: "custom" },
        tokens: null,
      };
      expect(await requestedScope()).toBe("custom");
    });
  });

  describe("server URL credentials", () => {
    beforeEach(() => {
      serverUrl = `${MCP}/mcp?api_key=${API_KEY}`;
    });

    const invalidBodies: [string, () => Reply][] = [
      ...failures,
      ["non-JSON 2xx", () => text(200, "<html>")],
      ["a JSON array", () => json(200, [])],
      [
        "a network error that quotes the URL",
        () => new TypeError(`Failed to parse URL from ${serverUrl}`),
      ],
    ];

    it.each(invalidBodies)(
      "keeps the query string out of logs and errors on %s",
      async (_label, failure) => {
        legacySession();
        world.prm = failure;
        const results = [await start(), await refresh(), await exchange()];

        expect(logLines.length).toBeGreaterThan(0);
        expect(logLines.join("\n")).not.toContain(API_KEY);
        expect(JSON.stringify(results)).not.toContain(API_KEY);
      },
    );
  });
});
