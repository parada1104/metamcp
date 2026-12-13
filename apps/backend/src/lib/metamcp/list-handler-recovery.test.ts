import { ServerParameters } from "@repo/zod-types";
import { describe, expect, it, vi } from "vitest";

import { ConnectedClient } from "./client";
import {
  RecoverySessionPool,
  requestWithSessionRecovery,
} from "./list-handler-recovery";

// The exact envelope shape the backend produces when its session died
// (matches session-error.test.ts fixtures). isRecoverableBackendError
// must classify it as recoverable.
const sessionLostError = () =>
  new Error(
    'Error POSTing to endpoint (HTTP 404): {"jsonrpc":"2.0","id":"server-error","error":{"code":-32600,"message":"Session not found"}}',
  );

const transportLostError = () => new Error("Not connected");

const makeSession = (label: string): ConnectedClient =>
  ({ label }) as unknown as ConnectedClient;

const params = { uuid: "server-1", name: "test-server" } as ServerParameters;

const makePool = (freshSession: ConnectedClient | undefined) => {
  const pool: RecoverySessionPool = {
    invalidateServerConnection: vi.fn().mockResolvedValue(undefined),
    getSession: vi.fn().mockResolvedValue(freshSession),
  };
  return pool;
};

const baseOpts = (pool: RecoverySessionPool, session: ConnectedClient) => ({
  pool,
  sessionId: "session-abc",
  serverUuid: "server-1",
  params,
  namespaceUuid: "ns-1",
  operation: "tools/list",
  serverName: "test-server",
  session,
});

describe("requestWithSessionRecovery", () => {
  it("returns the first attempt's result without touching the pool", async () => {
    const session = makeSession("stale");
    const pool = makePool(undefined);
    const attempt = vi.fn().mockResolvedValue(["tool-a"]);

    const result = await requestWithSessionRecovery({
      ...baseOpts(pool, session),
      attempt,
    });

    expect(result).toEqual(["tool-a"]);
    expect(attempt).toHaveBeenCalledTimes(1);
    expect(attempt).toHaveBeenCalledWith(session);
    expect(pool.invalidateServerConnection).not.toHaveBeenCalled();
    expect(pool.getSession).not.toHaveBeenCalled();
  });

  it("invalidates, re-acquires, and retries once on a session-lost envelope", async () => {
    const stale = makeSession("stale");
    const fresh = makeSession("fresh");
    const pool = makePool(fresh);
    const attempt = vi
      .fn()
      .mockRejectedValueOnce(sessionLostError())
      .mockResolvedValueOnce(["tool-b"]);
    const onFreshSession = vi.fn();

    const result = await requestWithSessionRecovery({
      ...baseOpts(pool, stale),
      attempt,
      onFreshSession,
    });

    expect(result).toEqual(["tool-b"]);
    expect(pool.invalidateServerConnection).toHaveBeenCalledWith(
      "session-abc",
      "server-1",
    );
    expect(pool.getSession).toHaveBeenCalledWith(
      "session-abc",
      "server-1",
      params,
      "ns-1",
    );
    expect(onFreshSession).toHaveBeenCalledWith(fresh);
    expect(attempt).toHaveBeenNthCalledWith(1, stale);
    expect(attempt).toHaveBeenNthCalledWith(2, fresh);
  });

  it("recovers from the SDK transport-lost envelope too", async () => {
    const stale = makeSession("stale");
    const fresh = makeSession("fresh");
    const pool = makePool(fresh);
    const attempt = vi
      .fn()
      .mockRejectedValueOnce(transportLostError())
      .mockResolvedValueOnce("ok");

    await expect(
      requestWithSessionRecovery({ ...baseOpts(pool, stale), attempt }),
    ).resolves.toBe("ok");
    expect(pool.invalidateServerConnection).toHaveBeenCalledTimes(1);
  });

  it("rethrows non-recoverable errors without invalidating the pool", async () => {
    const session = makeSession("stale");
    const pool = makePool(undefined);
    const boom = new Error("schema validation failed");
    const attempt = vi.fn().mockRejectedValue(boom);

    await expect(
      requestWithSessionRecovery({ ...baseOpts(pool, session), attempt }),
    ).rejects.toBe(boom);
    expect(pool.invalidateServerConnection).not.toHaveBeenCalled();
    expect(attempt).toHaveBeenCalledTimes(1);
  });

  it("throws a re-init error when no fresh session can be established", async () => {
    const session = makeSession("stale");
    const pool = makePool(undefined);
    const attempt = vi.fn().mockRejectedValue(sessionLostError());

    await expect(
      requestWithSessionRecovery({ ...baseOpts(pool, session), attempt }),
    ).rejects.toThrow(
      /Failed to re-initialize session for server server-1 .* tools\/list/,
    );
    expect(attempt).toHaveBeenCalledTimes(1);
  });

  it("propagates the retry's failure when the fresh session also fails", async () => {
    const stale = makeSession("stale");
    const fresh = makeSession("fresh");
    const pool = makePool(fresh);
    const secondFailure = new Error("backend exploded after reconnect");
    const attempt = vi
      .fn()
      .mockRejectedValueOnce(sessionLostError())
      .mockRejectedValueOnce(secondFailure);

    await expect(
      requestWithSessionRecovery({ ...baseOpts(pool, stale), attempt }),
    ).rejects.toBe(secondFailure);
    expect(attempt).toHaveBeenCalledTimes(2);
  });

  describe("OAuth 401 runtime recovery", () => {
    const httpParams = {
      uuid: "server-1",
      name: "oauth-server",
      type: "STREAMABLE_HTTP",
      url: "https://mcp.example.com/mcp",
      bearerToken: "STATIC_FALLBACK",
      oauth_tokens: {
        access_token: "AT_expired",
        token_type: "Bearer",
        refresh_token: "RT_1",
      },
    } as ServerParameters;

    const unauthorizedError = () =>
      Object.assign(
        new Error(
          "Streamable HTTP error: Error POSTing to endpoint: Token expired",
        ),
        { code: 401 },
      );

    it("refreshes OAuth tokens, gets fresh session with updated oauth_tokens, and retries once", async () => {
      const stale = makeSession("stale");
      const fresh = makeSession("fresh");
      const newTokens = {
        access_token: "AT_new",
        token_type: "Bearer",
        refresh_token: "RT_2",
      };
      const pool: RecoverySessionPool = {
        invalidateServerConnection: vi.fn().mockResolvedValue(undefined),
        getSession: vi.fn().mockResolvedValue(fresh),
        recoverOAuthForServer: vi.fn().mockResolvedValue({
          recovered: true,
          refresh: { status: "refreshed", tokens: newTokens },
          oauthTokens: newTokens,
        }),
      };
      const attempt = vi
        .fn()
        .mockRejectedValueOnce(unauthorizedError())
        .mockResolvedValueOnce({ content: [{ type: "text", text: "ok" }] });
      const onFreshSession = vi.fn();

      const result = await requestWithSessionRecovery({
        ...baseOpts(pool, stale),
        params: undefined,
        resolveParams: vi.fn().mockResolvedValue(httpParams),
        operation: "tools/call (oauth-server__ping)",
        attempt,
        onFreshSession,
      });

      expect(result).toEqual({ content: [{ type: "text", text: "ok" }] });
      expect(pool.recoverOAuthForServer).toHaveBeenCalledWith(
        "server-1",
        httpParams,
        stale,
      );
      expect(pool.getSession).toHaveBeenCalledWith(
        "session-abc",
        "server-1",
        expect.objectContaining({
          oauth_tokens: newTokens,
          bearerToken: "STATIC_FALLBACK",
        }),
        "ns-1",
        { skipRefreshOn401: true },
      );
      expect(onFreshSession).toHaveBeenCalledWith(fresh);
      expect(attempt).toHaveBeenCalledTimes(2);
    });

    it("propagates 401 without retrying when refresh fails or refresh_token is missing", async () => {
      const stale = makeSession("stale");
      const pool: RecoverySessionPool = {
        invalidateServerConnection: vi.fn().mockResolvedValue(undefined),
        getSession: vi.fn(),
        recoverOAuthForServer: vi.fn().mockResolvedValue({
          recovered: false,
          refresh: { status: "no_refresh_token" },
        }),
      };
      const err = unauthorizedError();
      const attempt = vi.fn().mockRejectedValue(err);

      await expect(
        requestWithSessionRecovery({
          ...baseOpts(pool, stale),
          params: httpParams,
          attempt,
        }),
      ).rejects.toBe(err);
      expect(attempt).toHaveBeenCalledTimes(1);
      expect(pool.getSession).not.toHaveBeenCalled();
    });

    it("stops after 1 retry and propagates 401 cleanly when fresh session also returns 401", async () => {
      const stale = makeSession("stale");
      const fresh = makeSession("fresh");
      const newTokens = {
        access_token: "AT_new",
        token_type: "Bearer",
        refresh_token: "RT_2",
      };
      const pool: RecoverySessionPool = {
        invalidateServerConnection: vi.fn().mockResolvedValue(undefined),
        getSession: vi.fn().mockResolvedValue(fresh),
        recoverOAuthForServer: vi.fn().mockResolvedValue({
          recovered: true,
          refresh: { status: "refreshed", tokens: newTokens },
          oauthTokens: newTokens,
        }),
      };
      const firstErr = unauthorizedError();
      const secondErr = unauthorizedError();
      const attempt = vi
        .fn()
        .mockRejectedValueOnce(firstErr)
        .mockRejectedValueOnce(secondErr);

      await expect(
        requestWithSessionRecovery({
          ...baseOpts(pool, stale),
          params: httpParams,
          attempt,
        }),
      ).rejects.toBe(secondErr);
      expect(pool.recoverOAuthForServer).toHaveBeenCalledTimes(1);
      expect(attempt).toHaveBeenCalledTimes(2);
    });

    it("does not attempt OAuth refresh for STDIO servers", async () => {
      const stale = makeSession("stale");
      const pool: RecoverySessionPool = {
        invalidateServerConnection: vi.fn(),
        getSession: vi.fn(),
        recoverOAuthForServer: vi.fn(),
      };
      const err = unauthorizedError();
      const attempt = vi.fn().mockRejectedValue(err);

      await expect(
        requestWithSessionRecovery({
          ...baseOpts(pool, stale),
          params,
          attempt,
        }),
      ).rejects.toBe(err);
      expect(pool.recoverOAuthForServer).not.toHaveBeenCalled();
      expect(attempt).toHaveBeenCalledTimes(1);
    });

    it("recovers once without re-invalidating when session.evictedForOAuthRefresh is true on a read operation (tools/list) and attempt fails with Connection closed (-32000)", async () => {
      const evicted = makeSession("evicted");
      evicted.evictedForOAuthRefresh = true;
      const fresh = makeSession("fresh");
      const pool: RecoverySessionPool = {
        invalidateServerConnection: vi.fn(),
        invalidateStaleServerConnection: vi.fn(),
        getSession: vi.fn().mockResolvedValue(fresh),
        recoverOAuthForServer: vi.fn(),
      };
      const onFreshSession = vi.fn();
      const connClosedErr = Object.assign(
        new Error("MCP error -32000: Connection closed"),
        {
          code: -32000,
        },
      );
      const attempt = vi
        .fn()
        .mockRejectedValueOnce(connClosedErr)
        .mockResolvedValueOnce(["tool-a"]);

      const result = await requestWithSessionRecovery({
        ...baseOpts(pool, evicted),
        params: httpParams,
        operation: "tools/list",
        attempt,
        onFreshSession,
      });

      expect(result).toEqual(["tool-a"]);
      expect(pool.recoverOAuthForServer).not.toHaveBeenCalled();
      expect(pool.invalidateServerConnection).not.toHaveBeenCalled();
      expect(pool.invalidateStaleServerConnection).not.toHaveBeenCalled();
      expect(pool.getSession).toHaveBeenCalledWith(
        "session-abc",
        "server-1",
        httpParams,
        "ns-1",
        { skipRefreshOn401: true },
      );
      expect(onFreshSession).toHaveBeenCalledWith(fresh);
      expect(attempt).toHaveBeenCalledTimes(2);
    });

    it("recovers once when session.evictedForOAuthRefresh is true on a read operation (resources/read) and attempt fails with AbortError", async () => {
      const evicted = makeSession("evicted");
      evicted.evictedForOAuthRefresh = true;
      const fresh = makeSession("fresh");
      const pool: RecoverySessionPool = {
        invalidateServerConnection: vi.fn(),
        invalidateStaleServerConnection: vi.fn(),
        getSession: vi.fn().mockResolvedValue(fresh),
        recoverOAuthForServer: vi.fn(),
      };
      const abortErr = new Error("The operation was aborted");
      abortErr.name = "AbortError";
      const attempt = vi
        .fn()
        .mockRejectedValueOnce(abortErr)
        .mockResolvedValueOnce({
          contents: [{ uri: "mem://item", text: "ok" }],
        });

      const result = await requestWithSessionRecovery({
        ...baseOpts(pool, evicted),
        params: httpParams,
        operation: "resources/read",
        attempt,
      });

      expect(result).toEqual({ contents: [{ uri: "mem://item", text: "ok" }] });
      expect(pool.invalidateServerConnection).not.toHaveBeenCalled();
      expect(attempt).toHaveBeenCalledTimes(2);
    });

    it("does NOT retry tools/call on Connection closed (-32000) or AbortError after OAuth eviction, but still repoints session best-effort", async () => {
      for (const makeDisconnectError of [
        () =>
          Object.assign(new Error("MCP error -32000: Connection closed"), {
            code: -32000,
          }),
        () => {
          const err = new Error("The operation was aborted");
          err.name = "AbortError";
          return err;
        },
      ]) {
        const evicted = makeSession("evicted");
        evicted.evictedForOAuthRefresh = true;
        const fresh = makeSession("fresh");
        const pool: RecoverySessionPool = {
          invalidateServerConnection: vi.fn(),
          invalidateStaleServerConnection: vi.fn(),
          getSession: vi.fn().mockResolvedValue(fresh),
          recoverOAuthForServer: vi.fn(),
        };
        const onFreshSession = vi.fn();
        const disconnectErr = makeDisconnectError();
        let executions = 0;
        const attempt = vi.fn(async () => {
          executions += 1;
          throw disconnectErr;
        });

        await expect(
          requestWithSessionRecovery({
            ...baseOpts(pool, evicted),
            params: httpParams,
            operation: "tools/call (oauth-server__mutate)",
            retryOnEvictionDisconnect: false,
            attempt,
            onFreshSession,
          }),
        ).rejects.toBe(disconnectErr);

        expect(executions).toBe(1);
        expect(attempt).toHaveBeenCalledTimes(1);
        expect(pool.recoverOAuthForServer).not.toHaveBeenCalled();
        expect(pool.invalidateServerConnection).not.toHaveBeenCalled();
        expect(pool.invalidateStaleServerConnection).not.toHaveBeenCalled();
        expect(pool.getSession).toHaveBeenCalledWith(
          "session-abc",
          "server-1",
          httpParams,
          "ns-1",
          { skipRefreshOn401: true },
        );
        expect(onFreshSession).toHaveBeenCalledWith(fresh);
      }
    });

    it("does NOT trigger OAuth refresh or retry when tools/call fails with JSON-RPC -32602 Invalid record 401", async () => {
      const stale = makeSession("stale");
      const pool: RecoverySessionPool = {
        invalidateServerConnection: vi.fn(),
        invalidateStaleServerConnection: vi.fn(),
        getSession: vi.fn(),
        recoverOAuthForServer: vi.fn(),
      };
      const appErr = Object.assign(
        new Error("MCP error -32602: Invalid record 401"),
        { code: -32602 },
      );
      const attempt = vi.fn().mockRejectedValue(appErr);

      await expect(
        requestWithSessionRecovery({
          ...baseOpts(pool, stale),
          params: httpParams,
          operation: "tools/call (oauth-server__mutate)",
          retryOnEvictionDisconnect: false,
          attempt,
        }),
      ).rejects.toBe(appErr);

      expect(attempt).toHaveBeenCalledTimes(1);
      expect(pool.recoverOAuthForServer).not.toHaveBeenCalled();
      expect(pool.invalidateServerConnection).not.toHaveBeenCalled();
      expect(pool.getSession).not.toHaveBeenCalled();
    });

    it("does NOT retry non-disconnect application errors (e.g. -32602 Invalid params) even when evictedForOAuthRefresh is true", async () => {
      const evicted = makeSession("evicted");
      evicted.evictedForOAuthRefresh = true;
      const pool: RecoverySessionPool = {
        invalidateServerConnection: vi.fn(),
        invalidateStaleServerConnection: vi.fn(),
        getSession: vi.fn(),
        recoverOAuthForServer: vi.fn(),
      };
      const invalidParamsErr = Object.assign(
        new Error("MCP error -32602: Invalid params"),
        { code: -32602 },
      );
      const attempt = vi.fn().mockRejectedValue(invalidParamsErr);

      await expect(
        requestWithSessionRecovery({
          ...baseOpts(pool, evicted),
          params: httpParams,
          attempt,
        }),
      ).rejects.toBe(invalidParamsErr);

      expect(pool.getSession).not.toHaveBeenCalled();
      expect(pool.invalidateServerConnection).not.toHaveBeenCalled();
      expect(attempt).toHaveBeenCalledTimes(1);
    });
  });
});
