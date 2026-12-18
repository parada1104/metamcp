/**
 * Regression tests for McpServerPool physical connection counting,
 * OAuth 401 eviction recovery under high session counts without DELETE,
 * global connection cap fallback, idle health recovery, and crash cleanup.
 */
import { ServerParameters } from "@repo/zod-types";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { mockConnectMetaMcpClient, mockTryRefreshUpstreamTokens } = vi.hoisted(
  () => ({
    mockConnectMetaMcpClient: vi.fn(),
    mockTryRefreshUpstreamTokens: vi.fn(),
  }),
);

vi.mock("./client", () => ({
  connectMetaMcpClient: mockConnectMetaMcpClient,
}));

vi.mock("../oauth-upstream/refresh-on-401", () => ({
  tryRefreshUpstreamTokens: mockTryRefreshUpstreamTokens,
}));

vi.mock("../config.service", () => ({
  configService: {
    getSessionLifetime: vi.fn().mockResolvedValue(null),
    getMcpTimeout: vi.fn().mockResolvedValue(60000),
    getMcpMaxTotalTimeout: vi.fn().mockResolvedValue(60000),
    getMcpResetTimeoutOnProgress: vi.fn().mockResolvedValue(true),
  },
}));

vi.mock("./server-error-tracker", () => ({
  serverErrorTracker: {
    recordServerCrash: vi.fn().mockResolvedValue(undefined),
    resetServerAttempts: vi.fn(),
    isServerInErrorState: vi.fn().mockResolvedValue(false),
    resetServerErrorState: vi.fn().mockResolvedValue(undefined),
  },
}));

import { ConnectedClient } from "./client";
import { McpServerPool } from "./mcp-server-pool";

const PoolConstructor = McpServerPool as unknown as new (
  defaultIdleCount?: number,
  maxTotalConnections?: number,
  maxConnectionsPerServer?: number,
) => McpServerPool;

function makeServerParams(
  uuid: string,
  name: string,
  overrides: Partial<ServerParameters> = {},
): ServerParameters {
  return {
    uuid,
    name,
    description: `${name} test server`,
    type: "STREAMABLE_HTTP",
    url: `http://127.0.0.1:3000/${name}/mcp`,
    stderr: "ignore",
    created_at: "2026-01-01T00:00:00Z",
    status: "ACTIVE",
    headers: {},
    forward_headers: {},
    ...overrides,
  };
}

function makeConnectedClient(
  id: string,
  oauthAccessToken?: string,
): ConnectedClient & { id: string; cleanup: ReturnType<typeof vi.fn> } {
  return {
    id,
    client: {
      ping: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient["client"],
    oauthAccessToken,
    cleanup: vi.fn().mockResolvedValue(undefined),
  };
}

describe("McpServerPool physical connection counting & OAuth eviction recovery", () => {
  let pool: McpServerPool;
  let createdCount: number;

  beforeEach(() => {
    vi.useFakeTimers();
    vi.clearAllMocks();
    createdCount = 0;
    mockConnectMetaMcpClient.mockImplementation(
      async (params: ServerParameters) => {
        createdCount += 1;
        return makeConnectedClient(
          `${params.name}#${createdCount}`,
          params.oauth_tokens?.access_token,
        );
      },
    );
  });

  afterEach(async () => {
    if (pool) {
      await pool.cleanupAll();
    }
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("reproduces production incident: 100+ leaked sessions + OAuth eviction of openconnector & horas-innside never starves getSession()", async () => {
    // Same limits as production: MAX_TOTAL_CONNECTIONS=100, maxConnectionsPerServer=5
    pool = new PoolConstructor(1, 100, 5);

    const jinna = makeServerParams("srv-jinna", "melon-alquimia-jinna", {
      type: "STDIO",
      command: "jinna",
    });
    const playwright = makeServerParams(
      "srv-playwright",
      "melon-alquimia-playwright",
      {
        type: "STDIO",
        command: "playwright",
      },
    );
    const openconnector = makeServerParams(
      "srv-openconnector",
      "openconnector",
      {
        oauth_tokens: {
          access_token: "AT_oc_v1",
          token_type: "Bearer",
          refresh_token: "RT_oc_v1",
        },
      },
    );
    const horasInnside = makeServerParams("srv-horas", "horas-innside", {
      oauth_tokens: {
        access_token: "AT_hi_v1",
        token_type: "Bearer",
        refresh_token: "RT_hi_v1",
      },
    });

    const allServers = [jinna, playwright, openconnector, horasInnside];

    // Simulate 95 public StreamableHTTP sessions that never send DELETE.
    // Previously, slot-based counting inflated active count to 95 * 4 = 380/100
    // (and 95/5 per server), permanently breaking any server evicted below cap 5.
    for (let i = 1; i <= 95; i++) {
      const sid = `leaked-session-${i}`;
      for (const srv of allServers) {
        const client = await pool.getSession(sid, srv.uuid, srv, "ns-global");
        expect(client).toBeDefined();
      }
      // Flush microtasks so background createIdleSessionAsync settles
      await Promise.resolve();
    }

    const statusBeforeEviction = pool.getPoolStatus();
    expect(statusBeforeEviction.activeSessionIds).toHaveLength(95);
    // Physical connections must stay bounded by per-server cap (5 per server = 20 total max)
    expect(statusBeforeEviction.active).toBeLessThanOrEqual(20);
    for (const srv of allServers) {
      expect(
        statusBeforeEviction.perServerCounts?.[srv.uuid],
      ).toBeLessThanOrEqual(5);
    }

    // Trigger OAuth 401 refresh eviction for openconnector
    mockTryRefreshUpstreamTokens.mockResolvedValueOnce({
      status: "refreshed",
      tokens: {
        access_token: "AT_oc_v2",
        token_type: "Bearer",
        expires_in: 3600,
        refresh_token: "RT_oc_v2",
      },
    });
    const ocRecovery = await pool.recoverOAuthForServer(
      openconnector.uuid,
      openconnector,
    );
    expect(ocRecovery.recovered).toBe(true);

    // Trigger OAuth 401 refresh eviction for horas-innside
    mockTryRefreshUpstreamTokens.mockResolvedValueOnce({
      status: "refreshed",
      tokens: {
        access_token: "AT_hi_v2",
        token_type: "Bearer",
        expires_in: 3600,
        refresh_token: "RT_hi_v2",
      },
    });
    const hiRecovery = await pool.recoverOAuthForServer(
      horasInnside.uuid,
      horasInnside,
    );
    expect(hiRecovery.recovered).toBe(true);

    // Open 15 MORE sessions without DELETE: every server (including openconnector
    // and horas-innside whose counts dropped to 0 after eviction) MUST resolve!
    for (let i = 96; i <= 110; i++) {
      const sid = `post-eviction-session-${i}`;
      const jinnaClient = await pool.getSession(
        sid,
        jinna.uuid,
        jinna,
        "ns-global",
      );
      const pwClient = await pool.getSession(
        sid,
        playwright.uuid,
        playwright,
        "ns-global",
      );
      const ocClient = await pool.getSession(
        sid,
        openconnector.uuid,
        openconnector,
        "ns-global",
      );
      const hiClient = await pool.getSession(
        sid,
        horasInnside.uuid,
        horasInnside,
        "ns-global",
      );

      expect(jinnaClient).toBeDefined();
      expect(pwClient).toBeDefined();
      expect(ocClient).toBeDefined();
      expect(ocClient?.oauthAccessToken).toBe("AT_oc_v2");
      expect(hiClient).toBeDefined();
      expect(hiClient?.oauthAccessToken).toBe("AT_hi_v2");
      await Promise.resolve();
    }

    const statusAfter = pool.getPoolStatus();
    expect(statusAfter.activeSessionIds).toHaveLength(110);
    expect(statusAfter.active).toBeLessThanOrEqual(20);
    for (const srv of allServers) {
      expect(statusAfter.perServerCounts?.[srv.uuid]).toBeLessThanOrEqual(5);
    }
  });

  it("reuses an existing active connection for a server when genuine global physical cap is reached below per-server cap", async () => {
    // Tight global physical cap = 3, per-server cap = 5
    pool = new PoolConstructor(1, 3, 5);

    const srvA = makeServerParams("srv-a", "server-a");
    const srvB = makeServerParams("srv-b", "server-b");
    const srvC = makeServerParams("srv-c", "server-c");

    // Populate 3 distinct physical active connections (1 each for A, B, C) -> at global cap 3
    const clientA1 = await pool.getSession("s1", srvA.uuid, srvA);
    const clientB1 = await pool.getSession("s1", srvB.uuid, srvB);
    const clientC1 = await pool.getSession("s1", srvC.uuid, srvC);
    await Promise.resolve();

    // Remove any idle standbys so only the 3 active clients occupy the global cap of 3
    const internals = pool as unknown as {
      idleSessions: Record<string, ConnectedClient>;
    };
    internals.idleSessions = {};

    expect(clientA1).toBeDefined();
    expect(clientB1).toBeDefined();
    expect(clientC1).toBeDefined();

    // New session asks for srvA: per-server count is 1 < 5, global count is 3/3.
    // Must reuse clientA1 instead of returning undefined!
    const clientA2 = await pool.getSession("s2", srvA.uuid, srvA);
    expect(clientA2).toBe(clientA1);
  });

  it("evicts an unused idle standby from another server when global physical cap is reached and target server has 0 connections", async () => {
    // Global physical cap = 2, per-server cap = 5
    pool = new PoolConstructor(1, 2, 5);

    const srvA = makeServerParams("srv-a", "server-a");
    const srvB = makeServerParams("srv-b", "server-b");

    // Create 1 active + 1 idle standby for srvA -> fills global cap 2/2
    const clientA = await pool.getSession("s1", srvA.uuid, srvA);
    await Promise.resolve();
    expect(clientA).toBeDefined();

    const internals = pool as unknown as {
      idleSessions: Record<string, ConnectedClient>;
    };
    const idleA = internals.idleSessions[srvA.uuid];
    expect(idleA).toBeDefined();

    // Now srvB (0 connections, e.g. post-OAuth-eviction) requests a session.
    // Pool must evict srvA's unused idle standby so srvB can connect!
    const clientB = await pool.getSession("s1", srvB.uuid, srvB);
    expect(clientB).toBeDefined();
    expect(idleA.cleanup).toHaveBeenCalledTimes(1);
    expect(internals.idleSessions[srvA.uuid]).toBeUndefined();
  });

  it("does not reuse another session's connection across sessions on global cap for forward_headers servers", async () => {
    pool = new PoolConstructor(1, 1, 5);

    const fwdServer = makeServerParams("srv-fwd", "forward-server", {
      forward_headers: { "X-User-Token": "X-User-Token" },
    });

    const c1 = await pool.getSession("s1", fwdServer.uuid, {
      ...fwdServer,
      headers: { "X-User-Token": "user-1" },
    });
    expect(c1).toBeDefined();

    // Global cap is 1/1 and server requires forwarded headers -> must NOT leak s1's client to s2
    const c2 = await pool.getSession("s2", fwdServer.uuid, {
      ...fwdServer,
      headers: { "X-User-Token": "user-2" },
    });
    expect(c2).toBeUndefined();
    expect(mockConnectMetaMcpClient).toHaveBeenCalledTimes(1);
  });

  it.each([
    { maxTotal: 1, maxPerServer: 1 },
    { maxTotal: 10, maxPerServer: 1 },
  ])(
    "refuses cross-session reuse and returns undefined at per-server cap for forward_headers (maxTotal=$maxTotal, maxPerServer=$maxPerServer)",
    async ({ maxTotal, maxPerServer }) => {
      pool = new PoolConstructor(1, maxTotal, maxPerServer);

      const fwdServer = makeServerParams("srv-fwd-cap", "forward-server-cap", {
        forward_headers: { "X-User-Token": "X-User-Token" },
      });

      const c1 = await pool.getSession("s1", fwdServer.uuid, {
        ...fwdServer,
        headers: { "X-User-Token": "user-a" },
      });
      expect(c1).toBeDefined();

      const c2 = await pool.getSession("s2", fwdServer.uuid, {
        ...fwdServer,
        headers: { "X-User-Token": "user-b" },
      });
      expect(c2).toBeUndefined();
      expect(c2).not.toBe(c1);
      expect(mockConnectMetaMcpClient).toHaveBeenCalledTimes(1);
    },
  );

  it("reserves global capacity synchronously before await so two concurrent getSession() calls cannot exceed maxTotalConnections=1", async () => {
    pool = new PoolConstructor(1, 1, 5);

    const srvA = makeServerParams("srv-race-a", "race-a");
    const srvB = makeServerParams("srv-race-b", "race-b");

    let resolveFirst!: (client: ConnectedClient) => void;
    const firstClient = makeConnectedClient("race-a#1");
    mockConnectMetaMcpClient.mockImplementationOnce(
      () =>
        new Promise<ConnectedClient>((resolve) => {
          resolveFirst = resolve;
        }),
    );

    const p1 = pool.getSession("s1", srvA.uuid, srvA);
    const p2 = pool.getSession("s2", srvB.uuid, srvB);

    const r2 = await p2;
    expect(r2).toBeUndefined();
    expect(mockConnectMetaMcpClient).toHaveBeenCalledTimes(1);

    resolveFirst(firstClient);
    const r1 = await p1;
    expect(r1).toBe(firstClient);

    const status = pool.getPoolStatus();
    expect(status.active).toBe(1);
    expect(status.idle).toBe(0);
    expect(mockConnectMetaMcpClient).toHaveBeenCalledTimes(1);
  });

  it("reserves per-server capacity synchronously before await for concurrent forward_headers getSession() calls at maxConnectionsPerServer=1", async () => {
    pool = new PoolConstructor(1, 10, 1);

    const fwdServer = makeServerParams("srv-fwd-race", "forward-race", {
      forward_headers: { "X-User-Token": "X-User-Token" },
    });

    let resolveFirst!: (client: ConnectedClient) => void;
    const firstClient = makeConnectedClient("fwd-race#1");
    mockConnectMetaMcpClient.mockImplementationOnce(
      () =>
        new Promise<ConnectedClient>((resolve) => {
          resolveFirst = resolve;
        }),
    );

    const p1 = pool.getSession("s1", fwdServer.uuid, {
      ...fwdServer,
      headers: { "X-User-Token": "user-1" },
    });
    const p2 = pool.getSession("s2", fwdServer.uuid, {
      ...fwdServer,
      headers: { "X-User-Token": "user-2" },
    });

    const r2 = await p2;
    expect(r2).toBeUndefined();
    expect(mockConnectMetaMcpClient).toHaveBeenCalledTimes(1);

    resolveFirst(firstClient);
    const r1 = await p1;
    expect(r1).toBe(firstClient);
    expect(pool.getPoolStatus().active).toBe(1);
    expect(mockConnectMetaMcpClient).toHaveBeenCalledTimes(1);
  });

  it("releases reserved capacity when a suspended connect fails so a subsequent getSession() succeeds", async () => {
    pool = new PoolConstructor(1, 1, 1);

    const srv = makeServerParams("srv-fail-then-ok", "fail-then-ok");

    let rejectFirst!: (error: Error) => void;
    const recoveryClient = makeConnectedClient("recovery#1");
    mockConnectMetaMcpClient
      .mockImplementationOnce(
        () =>
          new Promise<ConnectedClient>((_resolve, reject) => {
            rejectFirst = reject;
          }),
      )
      .mockResolvedValueOnce(recoveryClient);

    const p1 = pool.getSession("s1", srv.uuid, srv);
    // While p1 is suspended, capacity is reserved so concurrent s2 is rejected
    const blocked = await pool.getSession("s2", srv.uuid, srv);
    expect(blocked).toBeUndefined();

    rejectFirst(new Error("connect failed"));
    await expect(p1).rejects.toThrow("connect failed");

    // Reservation must be released so a subsequent getSession() succeeds cleanly
    const recovered = await pool.getSession("s3", srv.uuid, srv);
    expect(recovered).toBe(recoveryClient);
    expect(pool.getPoolStatus().active).toBe(1);
  });

  it("discards a connection built with a superseded OAuth token if refresh completed mid-connect", async () => {
    pool = new PoolConstructor(1, 100, 5);

    const srv = makeServerParams("srv-oc", "openconnector", {
      oauth_tokens: {
        access_token: "AT_old",
        token_type: "Bearer",
        refresh_token: "RT_old",
      },
    });

    let resolveFirstConnect!: (client: ConnectedClient) => void;
    const firstClient = makeConnectedClient("oc-old", "AT_old");
    const freshClient = makeConnectedClient("oc-fresh", "AT_new");

    mockConnectMetaMcpClient
      .mockImplementationOnce(
        () =>
          new Promise<ConnectedClient>((resolve) => {
            resolveFirstConnect = resolve;
          }),
      )
      .mockResolvedValueOnce(freshClient);

    mockTryRefreshUpstreamTokens.mockResolvedValueOnce({
      status: "refreshed",
      tokens: {
        access_token: "AT_new",
        token_type: "Bearer",
        expires_in: 3600,
        refresh_token: "RT_new",
      },
    });

    const pendingSession = pool.getSession("s1", srv.uuid, srv);
    // While s1's connect with AT_old is in flight, OAuth refresh rotates AT_old -> AT_new
    await pool.recoverOAuthForServer(srv.uuid, srv);
    // Now the stale connect resolves with AT_old
    resolveFirstConnect(firstClient);

    const result = await pendingSession;
    expect(result).toBe(freshClient);
    expect(firstClient.cleanup).toHaveBeenCalledTimes(1);
  });

  it("does not throw or leak when cleanupSession runs while createNewConnection is in flight", async () => {
    pool = new PoolConstructor(1, 100, 5);

    const srv = makeServerParams("srv-slow", "slow-server");
    let resolveConnect!: (client: ConnectedClient) => void;
    const slowClient = makeConnectedClient("slow-1");
    mockConnectMetaMcpClient.mockImplementationOnce(
      () =>
        new Promise<ConnectedClient>((resolve) => {
          resolveConnect = resolve;
        }),
    );

    const pending = pool.getSession("s-closing", srv.uuid, srv);
    await pool.cleanupSession("s-closing");
    resolveConnect(slowClient);

    const result = await pending;
    expect(result).toBeUndefined();
    // Recycled to empty idle slot instead of leaking or throwing
    const status = pool.getPoolStatus();
    expect(status.idleServerUuids).toContain(srv.uuid);
    expect(status.activeSessionIds).not.toContain("s-closing");
  });

  it("checkIdleSessionHealth recreates missing idle sessions even when idleSessions is completely empty", async () => {
    pool = new PoolConstructor(1, 100, 5);

    const srvNormal = makeServerParams("srv-normal", "normal-srv");
    const srvFwd = makeServerParams("srv-fwd", "fwd-srv", {
      forward_headers: { "X-Auth": "X-Auth" },
    });

    const internals = pool as unknown as {
      serverParamsCache: Record<string, ServerParameters>;
      idleSessions: Record<string, ConnectedClient>;
      checkIdleSessionHealth: () => Promise<void>;
    };

    internals.serverParamsCache[srvNormal.uuid] = srvNormal;
    internals.serverParamsCache[srvFwd.uuid] = srvFwd;
    internals.idleSessions = {};

    await internals.checkIdleSessionHealth();
    await Promise.resolve();
    await Promise.resolve();

    expect(internals.idleSessions[srvNormal.uuid]).toBeDefined();
    expect(internals.idleSessions[srvFwd.uuid]).toBeUndefined();
  });

  it("deduplicates shared ConnectedClient cleanup on server crash", async () => {
    pool = new PoolConstructor(1, 100, 1);

    const srv = makeServerParams("srv-crash", "crash-srv", {
      type: "STDIO",
      command: "dummy",
    });

    const c1 = await pool.getSession("s1", srv.uuid, srv);
    const c2 = await pool.getSession("s2", srv.uuid, srv);
    const c3 = await pool.getSession("s3", srv.uuid, srv);
    expect(c1).toBeDefined();
    expect(c2).toBe(c1);
    expect(c3).toBe(c1);

    await pool.handleServerCrashWithoutNamespace(srv.uuid, 1, null);

    expect(c1?.cleanup).toHaveBeenCalledTimes(1);
    expect(pool.getSessionConnections("s1")?.[srv.uuid]).toBeUndefined();
    expect(pool.getSessionConnections("s2")?.[srv.uuid]).toBeUndefined();
    expect(pool.getSessionConnections("s3")?.[srv.uuid]).toBeUndefined();
  });
});
