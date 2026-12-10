/**
 * Connect-loop refresh-on-401 tests for `connectMetaMcpClient`.
 *
 * SDK 1.32.2 throws `StreamableHTTPError(401, "Error POSTing to endpoint:
 * <body>")` — the HTTP status lives only in `.code`, never in the message.
 * The connect loop must classify that as an upstream unauthorized error,
 * run `tryRefreshUpstreamTokens`, and retry with the rotated access token.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  // Each StreamableHTTPClientTransport construction, with its options.
  transports: [] as Array<{ url: URL; opts?: unknown }>,
  // Client.connect behaviour queue: "fail401" | "ok".
  connectPlan: [] as Array<"fail401" | "ok">,
  tryRefresh: vi.fn(),
  getServerMaxAttempts: vi.fn(async () => 1),
  findSession: vi.fn(async () => null),
}));

vi.mock("@modelcontextprotocol/sdk/client/index.js", () => ({
  Client: class MockClient {
    async connect(): Promise<void> {
      const step = mocks.connectPlan.shift() ?? "ok";
      if (step === "fail401") {
        const err = new Error(
          "Streamable HTTP error: Error POSTing to endpoint: token inválido, vencido o revocado",
        ) as Error & { code?: number };
        err.name = "StreamableHTTPError";
        err.code = 401;
        throw err;
      }
    }
    async close(): Promise<void> {}
  },
}));

vi.mock("@modelcontextprotocol/sdk/client/streamableHttp.js", () => ({
  StreamableHTTPClientTransport: class MockStreamableTransport {
    constructor(url: URL, opts?: unknown) {
      mocks.transports.push({ url, opts });
    }
    async close(): Promise<void> {}
  },
  StreamableHTTPError: class MockStreamableHTTPError extends Error {
    code: number | undefined;
    constructor(code: number | undefined, message: string | undefined) {
      super(`Streamable HTTP error: ${message}`);
      this.code = code;
    }
  },
}));

vi.mock("@modelcontextprotocol/sdk/client/sse.js", () => ({
  SSEClientTransport: class MockSseTransport {
    async close(): Promise<void> {}
  },
  SseError: class MockSseError extends Error {
    code: number | undefined;
    constructor(code: number | undefined, message: string | undefined) {
      super(`SSE error: ${message}`);
      this.code = code;
    }
  },
}));

vi.mock("@modelcontextprotocol/sdk/client/stdio.js", () => ({}));

vi.mock("../stdio-transport/process-managed-transport", () => ({
  ProcessManagedStdioTransport: class MockStdioTransport {
    async close(): Promise<void> {}
  },
}));

vi.mock("../oauth-upstream/refresh-on-401", () => ({
  tryRefreshUpstreamTokens: mocks.tryRefresh,
}));

vi.mock("../oauth-upstream/retry-post-auth", () => ({
  recoverFromPostAuthRace: vi.fn(async () => ({ kind: "skipped" })),
}));

vi.mock("../../db/repositories", () => ({
  oauthSessionsRepository: {
    findByMcpServerUuid: mocks.findSession,
  },
}));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {
    findByMcpServerUuid: mocks.findSession,
  },
}));

vi.mock("./server-error-tracker", () => ({
  serverErrorTracker: {
    getServerMaxAttempts: mocks.getServerMaxAttempts,
    isServerInErrorState: vi.fn(async () => false),
    resetServerErrorState: vi.fn(async () => undefined),
  },
}));

vi.mock("./log-store", () => ({
  metamcpLogStore: { addLog: vi.fn() },
}));

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

import { connectMetaMcpClient } from "./client";

const serverParams = () => ({
  uuid: "00000000-0000-0000-0000-000000000401",
  name: "horas-innside",
  description: "",
  type: "STREAMABLE_HTTP" as const,
  url: "https://innside.example.com/mcp",
  args: [] as string[],
  env: {},
  headers: {},
  forward_headers: {},
  created_at: new Date().toISOString(),
  status: "active" as const,
  stderr: "inherit" as const,
  oauth_tokens: {
    access_token: "EXPIRED_AT",
    token_type: "Bearer",
    expires_in: 3600,
    refresh_token: "RT_stored",
  },
});

describe("connectMetaMcpClient refresh-on-401", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.transports.length = 0;
    mocks.connectPlan.length = 0;
    mocks.getServerMaxAttempts.mockResolvedValue(1);
    mocks.findSession.mockResolvedValue(null);
  });

  it("refreshes tokens and retries with the new access token when connect throws StreamableHTTPError 401", async () => {
    mocks.connectPlan.push("fail401", "ok");
    mocks.tryRefresh.mockResolvedValue({
      status: "refreshed",
      tokens: {
        access_token: "NEW_AT",
        token_type: "Bearer",
        expires_in: 3600,
        refresh_token: "RT_rotated",
      },
    });

    const result = await connectMetaMcpClient(serverParams());

    expect(result).toBeDefined();
    expect(mocks.tryRefresh).toHaveBeenCalledTimes(1);
    // Second transport must carry the rotated token, not the expired one.
    expect(mocks.transports).toHaveLength(2);
    const secondOpts = mocks.transports[1].opts as {
      requestInit: { headers: Record<string, string> };
    };
    expect(secondOpts.requestInit.headers.Authorization).toBe("Bearer NEW_AT");
    await result?.cleanup();
  });

  it("does not refresh when the server has no refresh_token on file", async () => {
    mocks.connectPlan.push("fail401");
    const params = serverParams();
    params.oauth_tokens = {
      access_token: "EXPIRED_AT",
      token_type: "Bearer",
    } as typeof params.oauth_tokens;
    mocks.tryRefresh.mockResolvedValue({ status: "refreshed", tokens: {} });

    const result = await connectMetaMcpClient(params);

    expect(result).toBeUndefined();
    expect(mocks.tryRefresh).not.toHaveBeenCalled();
  });

  it("refreshes at most once per connect when the upstream keeps returning 401", async () => {
    for (let i = 0; i < 20; i++) mocks.connectPlan.push("fail401");
    mocks.tryRefresh.mockResolvedValue({
      status: "refreshed",
      tokens: { access_token: "A", token_type: "Bearer", refresh_token: "R" },
    });

    await connectMetaMcpClient(serverParams());

    expect(mocks.tryRefresh).toHaveBeenCalledTimes(1);
  });
});
