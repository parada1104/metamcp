import type express from "express";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  getAccessToken: vi.fn(),
}));

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));
vi.mock("../db/repositories", () => ({
  oauthRepository: { getAccessToken: mocks.getAccessToken },
}));
vi.mock("../db/repositories/api-keys.repo", () => ({
  ApiKeysRepository: class {
    validateApiKey = vi.fn().mockResolvedValue({ valid: false });
  },
}));

import { authenticateApiKey } from "./api-key-oauth.middleware";

const OWNER = "user-owner";

function endpoint(overrides: Record<string, unknown> = {}) {
  return {
    uuid: "ep-uuid",
    name: "private-ep",
    namespace_uuid: "ns-uuid",
    user_id: OWNER,
    enable_api_key_auth: false,
    enable_oauth: true,
    use_query_param_auth: false,
    ...overrides,
  };
}

function run(token: string, ep = endpoint()) {
  const req = {
    headers: { authorization: `Bearer ${token}` },
    query: {},
    ip: "127.0.0.1",
    protocol: "http",
    get: () => "localhost:12028",
    endpoint: ep,
    endpointName: ep.name,
    namespaceUuid: ep.namespace_uuid,
  } as unknown as express.Request;
  const res = {
    statusCode: 200,
    body: undefined as unknown,
    status(code: number) {
      this.statusCode = code;
      return this;
    },
    json(body: unknown) {
      this.body = body;
      return this;
    },
    set() {
      return this;
    },
    setHeader() {
      return this;
    },
    header() {
      return this;
    },
  };
  const next = vi.fn();
  return authenticateApiKey(req, res as unknown as express.Response, next).then(
    () => ({ req, res, next }),
  );
}

const storedToken = (userId: string, expiresInMs: number) => ({
  access_token: "mcp_token_valid",
  client_id: "client",
  user_id: userId,
  scope: "admin",
  expires_at: new Date(Date.now() + expiresInMs),
  created_at: new Date(),
});

describe("authenticateApiKey with a MetaMCP-issued OAuth bearer", () => {
  beforeEach(() => {
    mocks.getAccessToken.mockReset();
    // APP_URL is the host-facing URL; inside the container it is unreachable.
    vi.stubEnv("APP_URL", "http://localhost:12028");
    vi.stubGlobal(
      "fetch",
      vi.fn().mockRejectedValue(
        Object.assign(new TypeError("fetch failed"), {
          cause: { code: "ECONNREFUSED" },
        }),
      ),
    );
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it("accepts a valid stored token without an HTTP self-call to APP_URL", async () => {
    mocks.getAccessToken.mockResolvedValue(storedToken(OWNER, 3_600_000));

    const { req, res, next } = await run("mcp_token_valid");

    expect(next).toHaveBeenCalledTimes(1);
    expect(res.statusCode).toBe(200);
    expect((req as unknown as { authMethod: string }).authMethod).toBe("oauth");
    expect((req as unknown as { oauthUserId: string }).oauthUserId).toBe(OWNER);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("rejects an expired token with 401", async () => {
    mocks.getAccessToken.mockResolvedValue(storedToken(OWNER, -1_000));

    const { res, next } = await run("mcp_token_valid");

    expect(next).not.toHaveBeenCalled();
    expect(res.statusCode).toBe(401);
  });

  it("rejects an unknown token with 401", async () => {
    mocks.getAccessToken.mockResolvedValue(null);

    const { res, next } = await run("mcp_token_unknown");

    expect(next).not.toHaveBeenCalled();
    expect(res.statusCode).toBe(401);
  });

  it("denies a valid token of another user on a private endpoint with 403", async () => {
    mocks.getAccessToken.mockResolvedValue(
      storedToken("someone-else", 3_600_000),
    );

    const { res, next } = await run("mcp_token_valid");

    expect(next).not.toHaveBeenCalled();
    expect(res.statusCode).toBe(403);
  });
});
