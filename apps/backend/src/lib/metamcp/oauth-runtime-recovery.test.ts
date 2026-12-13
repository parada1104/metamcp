import http from "node:http";
import { AddressInfo } from "node:net";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ServerParameters } from "@repo/zod-types";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

type StoredOAuthSession = {
  mcp_server_uuid: string;
  client_information: Record<string, unknown> | null;
  tokens: {
    access_token: string;
    token_type: string;
    expires_in?: number;
    scope?: string;
    refresh_token?: string;
  } | null;
  code_verifier: string | null;
  expected_state: string | null;
  updated_at: Date;
};

const state = vi.hoisted(() => ({
  oauthSession: null as StoredOAuthSession | null,
  serverConfig: null as ServerParameters | null,
  logMessages: [] as string[],
}));

const mockOAuthSessionsRepo = vi.hoisted(() => ({
  findByMcpServerUuid: vi.fn(async (uuid: string) =>
    state.oauthSession?.mcp_server_uuid === uuid
      ? state.oauthSession
      : undefined,
  ),
  upsert: vi.fn(
    async (input: {
      mcp_server_uuid: string;
      tokens?: StoredOAuthSession["tokens"];
    }) => {
      if (!state.oauthSession) {
        state.oauthSession = {
          mcp_server_uuid: input.mcp_server_uuid,
          client_information: null,
          tokens: input.tokens ?? null,
          code_verifier: null,
          expected_state: null,
          updated_at: new Date(),
        };
      } else {
        state.oauthSession = {
          ...state.oauthSession,
          ...(input.tokens ? { tokens: input.tokens } : {}),
          updated_at: new Date(),
        };
      }
      return state.oauthSession;
    },
  ),
}));

vi.mock("../../db/repositories", () => ({
  oauthSessionsRepository: mockOAuthSessionsRepo,
}));

vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: mockOAuthSessionsRepo,
}));

vi.mock("../../db/repositories/namespaces.repo", () => ({
  namespacesRepository: {
    findByUuid: vi.fn(async (uuid: string) => ({
      uuid,
      name: "test-ns",
      description: null,
    })),
  },
}));

vi.mock("../../trpc/tools.impl", () => ({
  syncToolsForServer: vi.fn().mockResolvedValue(undefined),
}));

vi.mock("./fetch-metamcp", () => ({
  getMcpServers: vi.fn(async () => {
    if (!state.serverConfig) return {};
    const oauthTokens = state.oauthSession?.tokens
      ? { ...state.oauthSession.tokens }
      : null;
    return {
      [state.serverConfig.uuid]: {
        ...state.serverConfig,
        oauth_tokens: oauthTokens,
      },
    };
  }),
}));

vi.mock("../config.service", () => ({
  configService: {
    getSessionLifetime: vi.fn().mockResolvedValue(null),
    getMaxConnections: vi.fn().mockResolvedValue(100),
    getMaxConnectionsPerServer: vi.fn().mockResolvedValue(5),
    getMcpTimeout: vi.fn().mockResolvedValue(5000),
    getMcpMaxTotalTimeout: vi.fn().mockResolvedValue(10000),
    getMcpResetTimeoutOnProgress: vi.fn().mockResolvedValue(true),
    getMaxAttempts: vi.fn().mockResolvedValue(1),
    isMcpListStrict: vi.fn().mockResolvedValue(false),
  },
}));

vi.mock("./server-error-tracker", () => ({
  serverErrorTracker: {
    getServerMaxAttempts: vi.fn().mockResolvedValue(1),
    isServerInErrorState: vi.fn().mockResolvedValue(false),
    resetServerErrorState: vi.fn().mockResolvedValue(undefined),
    recordServerCrash: vi.fn().mockResolvedValue(undefined),
    resetServerAttempts: vi.fn(),
  },
}));

vi.mock("./metamcp-middleware/audit-requests.functional", () => ({
  createAuditCallToolMiddleware:
    () =>
    <TReq, TRes>(next: (req: TReq, ctx: unknown) => Promise<TRes>) =>
      next,
}));

vi.mock("./metamcp-middleware/filter-tools.functional", () => ({
  createFilterCallToolMiddleware:
    () =>
    <TReq, TRes>(next: (req: TReq, ctx: unknown) => Promise<TRes>) =>
      next,
  createFilterListToolsMiddleware:
    () =>
    <TReq, TRes>(next: (req: TReq, ctx: unknown) => Promise<TRes>) =>
      next,
}));

vi.mock("./metamcp-middleware/tool-overrides.functional", () => ({
  createToolOverridesCallToolMiddleware:
    () =>
    <TReq, TRes>(next: (req: TReq, ctx: unknown) => Promise<TRes>) =>
      next,
  createToolOverridesListToolsMiddleware:
    () =>
    <TReq, TRes>(next: (req: TReq, ctx: unknown) => Promise<TRes>) =>
      next,
  mapOverrideNameToOriginal: vi.fn(async (name: string) => name),
}));

vi.mock("./metamcp-middleware/tool-identity", () => ({
  resolveToolIdentity: vi.fn(),
}));

vi.mock("../admin-mcp/admin-session-context", () => ({
  getAdminToolsContext: vi.fn().mockReturnValue(undefined),
}));

vi.mock("../admin-mcp/tools-registry", () => ({
  executeAdminTool: vi.fn(),
  getAdminToolsForMcp: vi.fn().mockReturnValue([]),
  isExposedAdminToolName: vi.fn().mockReturnValue(false),
}));

vi.mock("../../utils/logger", () => {
  const capture = (...args: unknown[]) => {
    state.logMessages.push(args.map(String).join(" "));
  };
  return {
    default: {
      info: vi.fn(capture),
      warn: vi.fn(capture),
      error: vi.fn(capture),
      debug: vi.fn(capture),
    },
  };
});

import {
  createOriginalCallToolHandler,
  createOriginalListToolsHandler,
} from "../../routers/public-metamcp/openapi/handlers";
import { mcpServerPool } from "./mcp-server-pool";
import { createServer } from "./metamcp-proxy";

interface UpstreamController {
  baseUrl: string;
  acceptedAccessTokens: Set<string>;
  rejectAllAccessTokens: boolean;
  rejectToolsCallAccessTokens: Set<string>;
  expectedRefreshToken: string;
  nextRotatedAccessToken: string;
  nextRotatedRefreshToken: string;
  refreshDelayMs: number;
  failRefreshStatus: number | null;
  failRefreshBody: Record<string, unknown> | null;
  tokenPostCount: number;
  mcpRequests: Array<{ method: string; authHeader?: string; status: number }>;
  toolsCallJsonRpcError: { code: number; message: string } | null;
  onToolsCall?: (rpc: {
    method: string;
    params?: {
      name?: string;
      arguments?: Record<string, unknown>;
      uri?: string;
    };
  }) => Promise<void>;
  onResourcesRead?: (rpc: {
    method: string;
    params?: {
      name?: string;
      arguments?: Record<string, unknown>;
      uri?: string;
    };
  }) => Promise<void>;
  close: () => Promise<void>;
}

async function startUpstreamServer(): Promise<UpstreamController> {
  const sseStreams = new Set<http.ServerResponse>();
  const sockets = new Set<import("node:net").Socket>();

  const ctrl: UpstreamController = {
    baseUrl: "",
    acceptedAccessTokens: new Set(["AT_initial_secret_token"]),
    rejectAllAccessTokens: false,
    rejectToolsCallAccessTokens: new Set<string>(),
    expectedRefreshToken: "RT_initial_secret_token",
    nextRotatedAccessToken: "AT_refreshed_secret_token",
    nextRotatedRefreshToken: "RT_rotated_secret_token",
    refreshDelayMs: 0,
    failRefreshStatus: null,
    failRefreshBody: null,
    tokenPostCount: 0,
    mcpRequests: [],
    toolsCallJsonRpcError: null,
    close: async () => {
      for (const stream of sseStreams) {
        stream.end();
      }
      sseStreams.clear();
      for (const socket of sockets) {
        socket.destroy();
      }
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      );
    },
  };

  const readBody = (req: http.IncomingMessage): Promise<string> =>
    new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      req.on("error", reject);
    });

  const handleJsonRpc = (
    bodyText: string,
    authHeader: string | undefined,
  ): { status: number; payload: unknown } => {
    const rpc = JSON.parse(bodyText) as {
      id?: string | number;
      method: string;
      params?: {
        name?: string;
        arguments?: Record<string, unknown>;
        uri?: string;
      };
    };

    if (rpc.id === undefined) {
      ctrl.mcpRequests.push({ method: rpc.method, authHeader, status: 202 });
      return { status: 202, payload: null };
    }

    let result: unknown;
    switch (rpc.method) {
      case "initialize":
        result = {
          protocolVersion: "2025-03-26",
          capabilities: { tools: {}, prompts: {}, resources: {} },
          serverInfo: { name: "upstream-oauth", version: "1.0.0" },
        };
        break;
      case "tools/list":
        result = {
          tools: [
            {
              name: "ping",
              description: "Ping upstream",
              inputSchema: { type: "object", properties: {} },
            },
          ],
        };
        break;
      case "tools/call":
        if (ctrl.toolsCallJsonRpcError) {
          ctrl.mcpRequests.push({
            method: rpc.method,
            authHeader,
            status: 200,
          });
          return {
            status: 200,
            payload: {
              jsonrpc: "2.0",
              id: rpc.id,
              error: ctrl.toolsCallJsonRpcError,
            },
          };
        }
        result = {
          content: [
            {
              type: "text",
              text: `tool:${rpc.params?.name}:auth=${authHeader ?? "<none>"}`,
            },
          ],
        };
        break;
      case "prompts/list":
        result = {
          prompts: [{ name: "greet", description: "Greet user" }],
        };
        break;
      case "prompts/get":
        result = {
          messages: [
            {
              role: "user",
              content: { type: "text", text: `prompt:${rpc.params?.name}` },
            },
          ],
        };
        break;
      case "resources/list":
        result = {
          resources: [{ uri: "mem://item", name: "item" }],
        };
        break;
      case "resources/read":
        result = {
          contents: [{ uri: rpc.params?.uri ?? "mem://item", text: "data" }],
        };
        break;
      default:
        result = {};
    }

    ctrl.mcpRequests.push({ method: rpc.method, authHeader, status: 200 });
    return {
      status: 200,
      payload: { jsonrpc: "2.0", id: rpc.id, result },
    };
  };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");

    if (
      req.method === "GET" &&
      url.pathname === "/.well-known/oauth-authorization-server"
    ) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          issuer: ctrl.baseUrl,
          token_endpoint: `${ctrl.baseUrl}/token`,
          token_endpoint_auth_methods_supported: ["none"],
        }),
      );
      return;
    }

    if (req.method === "POST" && url.pathname === "/token") {
      ctrl.tokenPostCount += 1;
      if (ctrl.refreshDelayMs > 0) {
        await new Promise((r) => setTimeout(r, ctrl.refreshDelayMs));
      }
      const raw = await readBody(req);
      const form = new URLSearchParams(raw);

      if (ctrl.failRefreshStatus !== null) {
        res.writeHead(ctrl.failRefreshStatus, {
          "Content-Type": "application/json",
        });
        res.end(
          JSON.stringify(ctrl.failRefreshBody ?? { error: "invalid_grant" }),
        );
        return;
      }

      if (form.get("refresh_token") !== ctrl.expectedRefreshToken) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            error: "invalid_grant",
            error_description: "Refresh token already consumed or invalid",
          }),
        );
        return;
      }

      const issuedAccess = ctrl.nextRotatedAccessToken;
      const issuedRefresh = ctrl.nextRotatedRefreshToken;
      ctrl.acceptedAccessTokens.add(issuedAccess);
      ctrl.expectedRefreshToken = issuedRefresh;

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          access_token: issuedAccess,
          token_type: "Bearer",
          expires_in: 3600,
          refresh_token: issuedRefresh,
        }),
      );
      return;
    }

    const authHeader = req.headers.authorization;
    const token = authHeader?.startsWith("Bearer ")
      ? authHeader.slice("Bearer ".length)
      : undefined;
    const isAuthorized = Boolean(
      !ctrl.rejectAllAccessTokens &&
      token &&
      ctrl.acceptedAccessTokens.has(token),
    );

    if (url.pathname === "/mcp") {
      if (req.method === "DELETE") {
        res.writeHead(200).end();
        return;
      }
      if (req.method === "GET") {
        res.writeHead(405).end();
        return;
      }
      if (req.method === "POST") {
        const bodyText = await readBody(req);
        const rpc = JSON.parse(bodyText) as {
          method: string;
          params?: {
            name?: string;
            arguments?: Record<string, unknown>;
            uri?: string;
          };
        };
        if (rpc.method === "tools/call" && ctrl.onToolsCall) {
          await ctrl.onToolsCall(rpc);
        }
        if (rpc.method === "resources/read" && ctrl.onResourcesRead) {
          await ctrl.onResourcesRead(rpc);
        }
        const rejectedForToolsCall =
          rpc.method === "tools/call" &&
          Boolean(token && ctrl.rejectToolsCallAccessTokens.has(token));
        if (!isAuthorized || rejectedForToolsCall) {
          ctrl.mcpRequests.push({
            method: rpc.method,
            authHeader,
            status: 401,
          });
          res.writeHead(401, {
            "Content-Type": "application/json",
            "WWW-Authenticate": 'Bearer error="invalid_token"',
          });
          res.end(JSON.stringify({ error: "invalid_token" }));
          return;
        }

        const { status, payload } = handleJsonRpc(bodyText, authHeader);
        if (status === 202) {
          res.writeHead(202).end();
          return;
        }
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Mcp-Session-Id": "upstream-session-1",
        });
        res.end(JSON.stringify(payload));
        return;
      }
    }

    if (url.pathname === "/sse" && req.method === "GET") {
      if (!isAuthorized) {
        ctrl.mcpRequests.push({
          method: "sse:connect",
          authHeader,
          status: 401,
        });
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "invalid_token" }));
        return;
      }
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      });
      res.write(`event: endpoint\ndata: /sse-messages\n\n`);
      sseStreams.add(res);
      req.on("close", () => sseStreams.delete(res));
      return;
    }

    if (url.pathname === "/sse-messages" && req.method === "POST") {
      const bodyText = await readBody(req);
      if (!isAuthorized) {
        const rpc = JSON.parse(bodyText) as { method: string };
        ctrl.mcpRequests.push({
          method: rpc.method,
          authHeader,
          status: 401,
        });
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "invalid_token" }));
        return;
      }
      const { status, payload } = handleJsonRpc(bodyText, authHeader);
      if (status === 200 && payload) {
        for (const stream of sseStreams) {
          stream.write(`event: message\ndata: ${JSON.stringify(payload)}\n\n`);
        }
      }
      res.writeHead(202).end();
      return;
    }

    res.writeHead(404).end();
  });

  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address() as AddressInfo;
  ctrl.baseUrl = `http://127.0.0.1:${addr.port}`;
  return ctrl;
}

async function connectProxyClient(
  namespaceUuid: string,
  sessionId: string,
): Promise<{
  client: Client;
  close: () => Promise<void>;
}> {
  const proxy = await createServer(namespaceUuid, sessionId);
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client(
    { name: "test-consumer", version: "1.0.0" },
    { capabilities: {} },
  );
  await Promise.all([
    proxy.server.connect(serverTransport),
    client.connect(clientTransport),
  ]);
  return {
    client,
    close: async () => {
      await client.close();
      await proxy.cleanup();
    },
  };
}

describe("Runtime OAuth 401 refresh over pooled HTTP/SSE connections", () => {
  const SERVER_UUID = "11111111-1111-4111-8111-111111111111";
  const NS_UUID = "22222222-2222-4222-8222-222222222222";
  let upstream: UpstreamController;

  beforeEach(async () => {
    vi.clearAllMocks();
    state.logMessages = [];
    upstream = await startUpstreamServer();
    const initialTokens = {
      access_token: "AT_initial_secret_token",
      token_type: "Bearer",
      expires_in: 3600,
      refresh_token: "RT_initial_secret_token",
    };
    state.oauthSession = {
      mcp_server_uuid: SERVER_UUID,
      client_information: {
        client_id: "client-1",
        token_endpoint: `${upstream.baseUrl}/token`,
      },
      tokens: initialTokens,
      code_verifier: null,
      expected_state: null,
      updated_at: new Date(),
    };
    state.serverConfig = {
      uuid: SERVER_UUID,
      name: "oauthsrv",
      description: "Test OAuth HTTP server",
      type: "STREAMABLE_HTTP",
      url: `${upstream.baseUrl}/mcp`,
      created_at: "2026-01-01T00:00:00Z",
      status: "active",
      stderr: "inherit",
      oauth_tokens: { ...initialTokens },
      bearerToken: "STATIC_BEARER_SHOULD_NOT_WIN",
      headers: {},
      forward_headers: {},
    };
  });

  afterEach(async () => {
    await mcpServerPool.cleanupAll();
    await upstream.close();
  });

  it("refreshes on 401 during tools/call on a reused pooled HTTP connection, replaces stale pool slots, retries once, and never logs raw tokens", async () => {
    const proxyClient = await connectProxyClient(NS_UUID, "session-http-1");

    try {
      // Populate tool mapping & warm pooled active + idle connections with AT_1.
      const listed = await proxyClient.client.listTools();
      expect(listed.tools.map((t) => t.name)).toEqual(["oauthsrv__ping"]);

      // Initial tools/call succeeds using AT_1 (prioritized over bearerToken).
      const firstCall = await proxyClient.client.callTool({
        name: "oauthsrv__ping",
        arguments: {},
      });
      expect(firstCall.content).toEqual([
        { type: "text", text: "tool:ping:auth=Bearer AT_initial_secret_token" },
      ]);

      const poolBefore = mcpServerPool as unknown as {
        activeSessions: Record<
          string,
          Record<string, { oauthAccessToken?: string }>
        >;
        idleSessions: Record<string, { oauthAccessToken?: string }>;
      };
      const staleActiveClient =
        poolBefore.activeSessions["session-http-1"]?.[SERVER_UUID];
      expect(staleActiveClient?.oauthAccessToken).toBe(
        "AT_initial_secret_token",
      );

      // Simulate AT_1 expiration upstream.
      upstream.acceptedAccessTokens.delete("AT_initial_secret_token");

      // Next tools/call on the reused pooled connection gets 401 -> refreshes -> replaces pool -> retries once.
      const secondCall = await proxyClient.client.callTool({
        name: "oauthsrv__ping",
        arguments: {},
      });
      expect(secondCall.content).toEqual([
        {
          type: "text",
          text: "tool:ping:auth=Bearer AT_refreshed_secret_token",
        },
      ]);
      expect(upstream.tokenPostCount).toBe(1);

      const freshActiveClient =
        poolBefore.activeSessions["session-http-1"]?.[SERVER_UUID];
      expect(freshActiveClient).toBeDefined();
      expect(freshActiveClient).not.toBe(staleActiveClient);
      expect(freshActiveClient?.oauthAccessToken).toBe(
        "AT_refreshed_secret_token",
      );

      // Subsequent tools/call reuses the refreshed pooled connection directly (no extra refresh).
      const thirdCall = await proxyClient.client.callTool({
        name: "oauthsrv__ping",
        arguments: {},
      });
      expect(thirdCall.content).toEqual([
        {
          type: "text",
          text: "tool:ping:auth=Bearer AT_refreshed_secret_token",
        },
      ]);
      expect(upstream.tokenPostCount).toBe(1);

      // Precedence: bearerToken was preserved on serverConfig and oauth_tokens took precedence.
      expect(state.serverConfig?.bearerToken).toBe(
        "STATIC_BEARER_SHOULD_NOT_WIN",
      );

      // Security: raw tokens must never appear in logs.
      const allLogs = state.logMessages.join("\n");
      expect(allLogs).not.toContain("AT_initial_secret_token");
      expect(allLogs).not.toContain("AT_refreshed_secret_token");
      expect(allLogs).not.toContain("RT_initial_secret_token");
      expect(allLogs).not.toContain("RT_rotated_secret_token");
      expect(allLogs).not.toContain("STATIC_BEARER_SHOULD_NOT_WIN");
    } finally {
      await proxyClient.close();
    }
  });

  it("refreshes on 401 during tools/call over a pooled SSE connection as well", async () => {
    if (!state.serverConfig) throw new Error("serverConfig missing");
    state.serverConfig = {
      ...state.serverConfig,
      type: "SSE",
      url: `${upstream.baseUrl}/sse`,
    };

    const proxyClient = await connectProxyClient(NS_UUID, "session-sse-1");

    try {
      await proxyClient.client.listTools();
      const firstCall = await proxyClient.client.callTool({
        name: "oauthsrv__ping",
        arguments: {},
      });
      expect(firstCall.content).toEqual([
        { type: "text", text: "tool:ping:auth=Bearer AT_initial_secret_token" },
      ]);

      // Expire AT_1 upstream.
      upstream.acceptedAccessTokens.delete("AT_initial_secret_token");

      const secondCall = await proxyClient.client.callTool({
        name: "oauthsrv__ping",
        arguments: {},
      });
      expect(secondCall.content).toEqual([
        {
          type: "text",
          text: "tool:ping:auth=Bearer AT_refreshed_secret_token",
        },
      ]);
      expect(upstream.tokenPostCount).toBe(1);
    } finally {
      await proxyClient.close();
    }
  });

  it("does not loop infinitely when upstream still returns 401 on tools/call retry after refresh (propagates error after 1 retry)", async () => {
    const proxyClient = await connectProxyClient(NS_UUID, "session-loop-1");

    try {
      await proxyClient.client.listTools();

      // Expire AT_1 completely, and make AT_2 pass initialize() but still return 401 on tools/call.
      upstream.acceptedAccessTokens.delete("AT_initial_secret_token");
      upstream.rejectToolsCallAccessTokens.add("AT_refreshed_secret_token");

      await expect(
        proxyClient.client.callTool({
          name: "oauthsrv__ping",
          arguments: {},
        }),
      ).rejects.toThrow();

      // Exactly one refresh attempt, and exactly two tools/call attempts (initial + 1 retry).
      expect(upstream.tokenPostCount).toBe(1);
      const toolCalls = upstream.mcpRequests.filter(
        (r) => r.method === "tools/call",
      );
      expect(toolCalls).toHaveLength(2);
      expect(toolCalls[0]?.authHeader).toBe("Bearer AT_initial_secret_token");
      expect(toolCalls[1]?.authHeader).toBe("Bearer AT_refreshed_secret_token");
    } finally {
      await proxyClient.close();
    }
  });

  it("does not loop infinitely when upstream rejects the refreshed token during reconnect initialize", async () => {
    const proxyClient = await connectProxyClient(NS_UUID, "session-loop-init");

    try {
      await proxyClient.client.listTools();

      upstream.rejectAllAccessTokens = true;

      await expect(
        proxyClient.client.callTool({
          name: "oauthsrv__ping",
          arguments: {},
        }),
      ).rejects.toThrow();

      // Single refresh attempt; reconnect aborts cleanly without looping.
      expect(upstream.tokenPostCount).toBe(1);
      const toolCalls = upstream.mcpRequests.filter(
        (r) => r.method === "tools/call",
      );
      expect(toolCalls).toHaveLength(1);
    } finally {
      await proxyClient.close();
    }
  });

  it("propagates 401 cleanly without retrying when refresh_token is missing or refresh fails", async () => {
    const proxyClient = await connectProxyClient(
      NS_UUID,
      "session-norefresh-1",
    );

    try {
      await proxyClient.client.listTools();
      if (!state.oauthSession) throw new Error("oauthSession missing");

      // Case A: refresh_token missing in oauth_sessions.
      state.oauthSession.tokens = {
        access_token: "AT_initial_secret_token",
        token_type: "Bearer",
      };
      upstream.acceptedAccessTokens.delete("AT_initial_secret_token");

      await expect(
        proxyClient.client.callTool({
          name: "oauthsrv__ping",
          arguments: {},
        }),
      ).rejects.toThrow();
      expect(upstream.tokenPostCount).toBe(0);

      // Case B: refresh_token present, but token endpoint returns 400 invalid_grant.
      state.oauthSession.tokens = {
        access_token: "AT_initial_secret_token",
        token_type: "Bearer",
        refresh_token: "RT_initial_secret_token",
      };
      upstream.failRefreshStatus = 400;
      upstream.failRefreshBody = { error: "invalid_grant" };

      await expect(
        proxyClient.client.callTool({
          name: "oauthsrv__ping",
          arguments: {},
        }),
      ).rejects.toThrow();
      expect(upstream.tokenPostCount).toBe(1);
      const toolCalls = upstream.mcpRequests.filter(
        (r) => r.method === "tools/call",
      );
      expect(toolCalls).toHaveLength(2);
    } finally {
      await proxyClient.close();
    }
  });

  it("uses single-flight per serverUuid so concurrent 401 tools/call requests trigger only 1 refresh and both succeed", async () => {
    const proxyClient = await connectProxyClient(NS_UUID, "session-conc-1");

    try {
      await proxyClient.client.listTools();

      // Slow down /token so both concurrent 401s overlap in flight.
      upstream.refreshDelayMs = 40;
      upstream.acceptedAccessTokens.delete("AT_initial_secret_token");

      const [resA, resB] = await Promise.all([
        proxyClient.client.callTool({
          name: "oauthsrv__ping",
          arguments: {},
        }),
        proxyClient.client.callTool({
          name: "oauthsrv__ping",
          arguments: {},
        }),
      ]);

      expect(resA.content).toEqual([
        {
          type: "text",
          text: "tool:ping:auth=Bearer AT_refreshed_secret_token",
        },
      ]);
      expect(resB.content).toEqual([
        {
          type: "text",
          text: "tool:ping:auth=Bearer AT_refreshed_secret_token",
        },
      ]);
      expect(upstream.tokenPostCount).toBe(1);
    } finally {
      await proxyClient.close();
    }
  });

  it("skips duplicate refresh when another session already rotated oauth_sessions before a staggered 401 arrives", async () => {
    const client1 = await connectProxyClient(NS_UUID, "session-stag-1");
    const client2 = await connectProxyClient(NS_UUID, "session-stag-2");

    try {
      await client1.client.listTools();
      await client2.client.listTools();

      // Expire AT_1 upstream.
      upstream.acceptedAccessTokens.delete("AT_initial_secret_token");

      // Session 1 recovers first (rotates AT_1 -> AT_2, RT_1 -> RT_2).
      const res1 = await client1.client.callTool({
        name: "oauthsrv__ping",
        arguments: {},
      });
      expect(res1.content).toEqual([
        {
          type: "text",
          text: "tool:ping:auth=Bearer AT_refreshed_secret_token",
        },
      ]);
      expect(upstream.tokenPostCount).toBe(1);

      // Session 2 now invokes tools/call (its cached toolToClient was closed/stale).
      // It recovers using the already-rotated AT_2 without burning RT_2!
      const res2 = await client2.client.callTool({
        name: "oauthsrv__ping",
        arguments: {},
      });
      expect(res2.content).toEqual([
        {
          type: "text",
          text: "tool:ping:auth=Bearer AT_refreshed_secret_token",
        },
      ]);
      expect(upstream.tokenPostCount).toBe(1);
    } finally {
      await client1.close();
      await client2.close();
    }
  });

  it("recovers prompts/get and resources/read on 401 using the shared recovery path", async () => {
    const proxyClient = await connectProxyClient(NS_UUID, "session-other-ops");

    try {
      await proxyClient.client.listPrompts();
      await proxyClient.client.listResources();

      upstream.acceptedAccessTokens.delete("AT_initial_secret_token");

      const promptRes = await proxyClient.client.getPrompt({
        name: "oauthsrv__greet",
      });
      expect(promptRes.messages[0]?.content).toEqual({
        type: "text",
        text: "prompt:greet",
      });
      expect(upstream.tokenPostCount).toBe(1);

      // Rotate a second time and test resources/read recovery.
      upstream.nextRotatedAccessToken = "AT_third_secret_token";
      upstream.nextRotatedRefreshToken = "RT_third_secret_token";
      upstream.acceptedAccessTokens.delete("AT_refreshed_secret_token");

      const resourceRes = await proxyClient.client.readResource({
        uri: "mem://item",
      });
      expect(resourceRes.contents[0]).toMatchObject({
        uri: "mem://item",
        text: "data",
      });
      expect(upstream.tokenPostCount).toBe(2);
    } finally {
      await proxyClient.close();
    }
  });

  it("propagates 401 without refresh when server only uses static bearerToken (no oauth_sessions)", async () => {
    if (!state.serverConfig) throw new Error("serverConfig missing");
    state.oauthSession = null;
    state.serverConfig = {
      ...state.serverConfig,
      oauth_tokens: null,
      bearerToken: "AT_initial_secret_token",
    };

    const proxyClient = await connectProxyClient(
      NS_UUID,
      "session-bearer-only",
    );

    try {
      await proxyClient.client.listTools();

      // Static bearer token is rejected upstream.
      upstream.acceptedAccessTokens.clear();

      await expect(
        proxyClient.client.callTool({
          name: "oauthsrv__ping",
          arguments: {},
        }),
      ).rejects.toThrow();

      expect(upstream.tokenPostCount).toBe(0);
    } finally {
      await proxyClient.close();
    }
  });

  it("recovers an in-flight concurrent read request (resources/read) whose transport is closed mid-flight by invalidateStaleOAuthConnections", async () => {
    const clientA = await connectProxyClient(
      NS_UUID,
      "session-inflight-read-A",
    );
    const clientB = await connectProxyClient(
      NS_UUID,
      "session-inflight-read-B",
    );

    let releaseSlow!: () => void;
    const slowGate = new Promise<void>((resolve) => {
      releaseSlow = resolve;
    });
    let markSlowEntered!: () => void;
    const slowEntered = new Promise<void>((resolve) => {
      markSlowEntered = resolve;
    });

    try {
      await clientA.client.listTools();
      await clientB.client.listResources();

      // Expire AT_1 upstream.
      upstream.acceptedAccessTokens.delete("AT_initial_secret_token");

      // Delay ONLY the initial in-flight readResource attempt at the upstream so
      // Request A finishes refreshing + closing Request B's transport mid-flight.
      let blockedSlowOnce = false;
      upstream.onResourcesRead = async () => {
        if (!blockedSlowOnce) {
          blockedSlowOnce = true;
          markSlowEntered();
          await slowGate;
        }
      };

      const readPromise = clientB.client.readResource({ uri: "mem://item" });

      await slowEntered;

      // Request A gets immediate 401 -> refreshes AT_1 -> AT_2 -> evicts & closes
      // Request B's in-flight transport -> succeeds.
      const resA = await clientA.client.callTool({
        name: "oauthsrv__ping",
        arguments: {},
      });
      expect(resA.content).toEqual([
        {
          type: "text",
          text: "tool:ping:auth=Bearer AT_refreshed_secret_token",
        },
      ]);

      // In-flight read recovers with AT_2 without a 2nd refresh.
      const readRes = await readPromise;
      expect(readRes.contents[0]).toMatchObject({
        uri: "mem://item",
        text: "data",
      });
      expect(upstream.tokenPostCount).toBe(1);
    } finally {
      upstream.onResourcesRead = undefined;
      releaseSlow();
      await clientA.close();
      await clientB.close();
    }
  });

  it("does NOT replay an in-flight mutating tools/call interrupted mid-flight by OAuth eviction, and succeeds on the next call using AT_2", async () => {
    const clientA = await connectProxyClient(
      NS_UUID,
      "session-inflight-call-A",
    );
    const clientB = await connectProxyClient(
      NS_UUID,
      "session-inflight-call-B",
    );

    let releaseSlow!: () => void;
    const slowGate = new Promise<void>((resolve) => {
      releaseSlow = resolve;
    });
    let markSlowEntered!: () => void;
    const slowEntered = new Promise<void>((resolve) => {
      markSlowEntered = resolve;
    });
    let sideEffectCount = 0;

    try {
      await clientA.client.listTools();
      await clientB.client.listTools();

      // Expire AT_1 upstream.
      upstream.acceptedAccessTokens.delete("AT_initial_secret_token");

      // Simulate a side-effecting upstream tools/call that starts executing
      // BEFORE Request A triggers OAuth eviction and closes Request B's transport.
      upstream.onToolsCall = async (rpc) => {
        if (rpc.params?.arguments?.mutate === true) {
          sideEffectCount += 1;
          markSlowEntered();
          await slowGate;
        }
      };

      const requestBPromise = clientB.client.callTool({
        name: "oauthsrv__ping",
        arguments: { mutate: true },
      });
      // Attach rejection expectation before awaiting clientA so Node/Vitest does
      // not flag the mid-flight eviction rejection as unhandled across awaits.
      const requestBExpectation = expect(requestBPromise).rejects.toThrow();

      await slowEntered;

      // Request A gets immediate 401 -> refreshes AT_1 -> AT_2 -> evicts & closes
      // Request B's in-flight transport -> succeeds.
      const resA = await clientA.client.callTool({
        name: "oauthsrv__ping",
        arguments: {},
      });
      expect(resA.content).toEqual([
        {
          type: "text",
          text: "tool:ping:auth=Bearer AT_refreshed_secret_token",
        },
      ]);

      // Request B must reject rather than replaying a potentially executed mutation.
      await requestBExpectation;
      expect(sideEffectCount).toBe(1);
      expect(upstream.tokenPostCount).toBe(1);

      // Subsequent tools/call on clientB uses the repointed fresh session with AT_2.
      upstream.onToolsCall = undefined;
      const followUp = await clientB.client.callTool({
        name: "oauthsrv__ping",
        arguments: {},
      });
      expect(followUp.content).toEqual([
        {
          type: "text",
          text: "tool:ping:auth=Bearer AT_refreshed_secret_token",
        },
      ]);
      expect(upstream.tokenPostCount).toBe(1);
    } finally {
      upstream.onToolsCall = undefined;
      releaseSlow();
      await clientA.close();
      await clientB.close();
    }
  });

  it("propagates JSON-RPC application error (-32602 Invalid record 401) without OAuth refresh or retry", async () => {
    const proxyClient = await connectProxyClient(NS_UUID, "session-app-32602");

    try {
      await proxyClient.client.listTools();

      upstream.toolsCallJsonRpcError = {
        code: -32602,
        message: "Invalid record 401",
      };

      await expect(
        proxyClient.client.callTool({
          name: "oauthsrv__ping",
          arguments: {},
        }),
      ).rejects.toThrow(/Invalid record 401/);

      expect(upstream.tokenPostCount).toBe(0);
      const toolCalls = upstream.mcpRequests.filter(
        (r) => r.method === "tools/call",
      );
      expect(toolCalls).toHaveLength(1);
    } finally {
      upstream.toolsCallJsonRpcError = null;
      await proxyClient.close();
    }
  });

  it("preserves superseded tokens across multi-rotation (AT_1 -> AT_2 -> AT_3) and clears cache when transitioning to static bearerToken", async () => {
    if (!state.serverConfig) throw new Error("serverConfig missing");
    const paramsAT1: ServerParameters = {
      ...state.serverConfig,
      oauth_tokens: {
        access_token: "AT_initial_secret_token",
        token_type: "Bearer",
        expires_in: 3600,
        refresh_token: "RT_initial_secret_token",
      },
    };

    const client1 = await mcpServerPool.getSession(
      "session-multi-1",
      SERVER_UUID,
      paramsAT1,
      NS_UUID,
    );
    expect(client1?.oauthAccessToken).toBe("AT_initial_secret_token");

    // Rotation 1: AT_1 -> AT_2
    const recovery1 = await mcpServerPool.recoverOAuthForServer(
      SERVER_UUID,
      paramsAT1,
      client1,
    );
    expect(recovery1.recovered).toBe(true);
    expect(recovery1.oauthTokens?.access_token).toBe(
      "AT_refreshed_secret_token",
    );

    const paramsAT2: ServerParameters = {
      ...state.serverConfig,
      oauth_tokens: recovery1.oauthTokens ?? null,
    };
    const client2 = await mcpServerPool.getSession(
      "session-multi-2",
      SERVER_UUID,
      paramsAT2,
      NS_UUID,
    );
    expect(client2?.oauthAccessToken).toBe("AT_refreshed_secret_token");

    // Rotation 2: AT_2 -> AT_3
    upstream.nextRotatedAccessToken = "AT_third_secret_token";
    upstream.nextRotatedRefreshToken = "RT_third_secret_token";
    const recovery2 = await mcpServerPool.recoverOAuthForServer(
      SERVER_UUID,
      paramsAT2,
      client2,
    );
    expect(recovery2.recovered).toBe(true);
    expect(recovery2.oauthTokens?.access_token).toBe("AT_third_secret_token");

    // A caller still holding pre-rotation AT_1 must be upgraded to AT_3.
    const upgradedFromAT1 = await mcpServerPool.getSession(
      "session-stale-at1",
      SERVER_UUID,
      paramsAT1,
      NS_UUID,
    );
    expect(upgradedFromAT1?.oauthAccessToken).toBe("AT_third_secret_token");

    // Transition server away from OAuth to a static bearerToken (oauth_tokens = null).
    upstream.acceptedAccessTokens.add("STATIC_BEARER_TOKEN_V2");
    const staticBearerParams: ServerParameters = {
      ...state.serverConfig,
      oauth_tokens: null,
      bearerToken: "STATIC_BEARER_TOKEN_V2",
    };
    const staticClient = await mcpServerPool.getSession(
      "session-static-transition",
      SERVER_UUID,
      staticBearerParams,
      NS_UUID,
    );
    expect(staticClient?.oauthAccessToken).toBeUndefined();

    const callResult = await staticClient?.client.callTool({
      name: "ping",
      arguments: {},
    });
    expect(callResult?.content).toEqual([
      {
        type: "text",
        text: "tool:ping:auth=Bearer STATIC_BEARER_TOKEN_V2",
      },
    ]);
  });

  it("recovers OpenAPI createOriginalListToolsHandler and createOriginalCallToolHandler on HTTP 401", async () => {
    const listToolsHandler = createOriginalListToolsHandler();
    const callToolHandler = createOriginalCallToolHandler();
    const handlerContext = {
      namespaceUuid: NS_UUID,
      sessionId: `openapi_${NS_UUID}`,
      endpointName: "test-openapi",
    };

    const initialList = await listToolsHandler(
      { method: "tools/list", params: {} },
      handlerContext,
    );
    expect(initialList.tools.map((t) => t.name)).toEqual(["oauthsrv__ping"]);

    // Expire AT_1 before OpenAPI tools/call.
    upstream.acceptedAccessTokens.delete("AT_initial_secret_token");

    const callResult = await callToolHandler(
      {
        method: "tools/call",
        params: { name: "oauthsrv__ping", arguments: {} },
      },
      handlerContext,
    );
    expect(callResult.content).toEqual([
      {
        type: "text",
        text: "tool:ping:auth=Bearer AT_refreshed_secret_token",
      },
    ]);
    expect(upstream.tokenPostCount).toBe(1);

    // Expire AT_2 before OpenAPI tools/list.
    upstream.nextRotatedAccessToken = "AT_third_secret_token";
    upstream.nextRotatedRefreshToken = "RT_third_secret_token";
    upstream.acceptedAccessTokens.delete("AT_refreshed_secret_token");

    const refreshedList = await listToolsHandler(
      { method: "tools/list", params: {} },
      handlerContext,
    );
    expect(refreshedList.tools.map((t) => t.name)).toEqual(["oauthsrv__ping"]);
    expect(upstream.tokenPostCount).toBe(2);
  });
});
