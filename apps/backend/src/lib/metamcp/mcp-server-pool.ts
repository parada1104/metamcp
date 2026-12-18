import { ServerParameters } from "@repo/zod-types";

import logger from "@/utils/logger";

import { configService } from "../config.service";
import type { RefreshResult } from "../oauth-upstream/refresh-on-401";
import { redactToken } from "../oauth-upstream/token-exchange";
import {
  ConnectedClient,
  connectMetaMcpClient,
  ConnectMetaMcpClientOptions,
} from "./client";
import { serverRequiresForwardedHeaders } from "./header-forwarding";
import { metamcpLogStore } from "./log-store";
import { serverErrorTracker } from "./server-error-tracker";

export interface OAuthServerRecoveryResult {
  recovered: boolean;
  refresh: RefreshResult;
  oauthTokens?: NonNullable<ServerParameters["oauth_tokens"]>;
}

export interface McpServerPoolStatus {
  idle: number;
  active: number;
  activeSessionIds: string[];
  idleServerUuids: string[];
  perServerCounts?: Record<string, number>;
  maxConnectionsPerServer?: number;
}

export class McpServerPool {
  // Singleton instance
  private static instance: McpServerPool | null = null;

  // Idle sessions: serverUuid -> ConnectedClient (no sessionId assigned yet)
  private idleSessions: Record<string, ConnectedClient> = {};

  // Active sessions: sessionId -> Record<serverUuid, ConnectedClient>
  private activeSessions: Record<string, Record<string, ConnectedClient>> = {};

  // Mapping: sessionId -> Set<serverUuid> for cleanup tracking
  private sessionToServers: Record<string, Set<string>> = {};

  // Session creation timestamps: sessionId -> timestamp
  private sessionTimestamps: Record<string, number> = {};

  // Server parameters cache: serverUuid -> ServerParameters
  private serverParamsCache: Record<string, ServerParameters> = {};

  // Track ongoing idle session creation to prevent duplicates
  private creatingIdleSessions: Set<string> = new Set();

  // Track in-flight active connection creations (per-server and global) reserved
  // synchronously before awaiting connectMetaMcpClient() so concurrent getSession()
  // calls cannot race past maxConnectionsPerServer or maxTotalConnections.
  private creatingActiveConnectionsByServer: Record<string, number> = {};
  private creatingActiveConnectionsTotal: number = 0;

  // Generation counter per server UUID: incremented by invalidateIdleSession() so
  // any in-flight createIdleSession / createIdleSessionAsync that resolves with a
  // stale generation knows to discard its result instead of storing it.
  private idleSessionGenerations: Record<string, number> = {};

  // Single-flight OAuth 401 recovery per server UUID: collapses concurrent
  // runtime 401s into one refresh + stale-connection eviction pass.
  private inFlightOAuthRecoveries: Map<string, Promise<RefreshResult>> =
    new Map();

  // Tracks the most recent in-process OAuth token rotation per server UUID so
  // concurrent callers holding pre-refresh ServerParameters don't overwrite
  // serverParamsCache or spawn new connections with the expired access_token.
  private latestRefreshedOAuthTokens: Record<
    string,
    {
      supersededAccessTokens: Set<string>;
      tokens: NonNullable<ServerParameters["oauth_tokens"]>;
    }
  > = {};

  // Session cleanup timer
  private cleanupTimer: NodeJS.Timeout | null = null;

  // Health check timer for idle sessions
  private healthCheckTimer: NodeJS.Timeout | null = null;

  // Background idle sessions by namespace: namespaceUuid -> any
  private backgroundIdleSessionsByNamespace: Map<string, Map<string, unknown>> =
    new Map();

  // Default number of idle sessions per server UUID
  private readonly defaultIdleCount: number;

  // Maximum total connections (idle + active) to prevent runaway process spawning
  private readonly maxTotalConnections: number;

  // Maximum connections per individual server UUID (prevents per-server process explosion)
  private readonly maxConnectionsPerServer: number;

  private constructor(
    defaultIdleCount: number = 1,
    maxTotalConnections: number = parseInt(
      process.env.MAX_TOTAL_CONNECTIONS || "100",
      10,
    ),
    maxConnectionsPerServer: number = 5,
  ) {
    this.defaultIdleCount = defaultIdleCount;
    this.maxTotalConnections = maxTotalConnections;
    this.maxConnectionsPerServer = maxConnectionsPerServer;
    this.startCleanupTimer();
    this.startHealthCheckTimer();
  }

  /**
   * Get the singleton instance
   */
  static getInstance(
    defaultIdleCount: number = 1,
    maxConnectionsPerServer: number = 5,
  ): McpServerPool {
    if (!McpServerPool.instance) {
      const envMax = parseInt(process.env.MAX_TOTAL_CONNECTIONS || "", 10);
      const maxConn = Number.isFinite(envMax) && envMax > 0 ? envMax : 100;
      McpServerPool.instance = new McpServerPool(
        defaultIdleCount,
        maxConn,
        maxConnectionsPerServer,
      );
    }
    return McpServerPool.instance;
  }

  /**
   * Count unique physical connections (idle + active + pending) for a specific server UUID.
   * Multiple active sessions may alias the same ConnectedClient when reusing at cap;
   * deduplicate by client reference so logical session slots never inflate the count.
   */
  private countConnectionsForServer(serverUuid: string): number {
    const uniqueClients = new Set<ConnectedClient>();

    // Count idle session
    const idleClient = this.idleSessions[serverUuid];
    if (idleClient) {
      uniqueClients.add(idleClient);
    }

    // Count unique active clients across all sessionIds
    for (const sessionServers of Object.values(this.activeSessions)) {
      const client = sessionServers[serverUuid];
      if (client) {
        uniqueClients.add(client);
      }
    }

    const pendingIdle = this.creatingIdleSessions.has(serverUuid) ? 1 : 0;
    const pendingActive =
      this.creatingActiveConnectionsByServer[serverUuid] ?? 0;

    return uniqueClients.size + pendingIdle + pendingActive;
  }

  /**
   * Synchronously reserve one active connection creation slot (per-server and
   * global) before awaiting connectMetaMcpClient(). Returns an idempotent
   * release callback that must be invoked after registering the ConnectedClient
   * or on failure/abort/session cleanup.
   */
  private reserveActiveConnectionSlot(serverUuid: string): () => void {
    this.creatingActiveConnectionsByServer[serverUuid] =
      (this.creatingActiveConnectionsByServer[serverUuid] ?? 0) + 1;
    this.creatingActiveConnectionsTotal += 1;

    let released = false;
    return () => {
      if (released) return;
      released = true;
      const remaining =
        (this.creatingActiveConnectionsByServer[serverUuid] ?? 1) - 1;
      if (remaining <= 0) {
        delete this.creatingActiveConnectionsByServer[serverUuid];
      } else {
        this.creatingActiveConnectionsByServer[serverUuid] = remaining;
      }
      this.creatingActiveConnectionsTotal = Math.max(
        0,
        this.creatingActiveConnectionsTotal - 1,
      );
    };
  }

  /**
   * Check if we can create another connection for a specific server
   */
  private canCreateConnectionForServer(serverUuid: string): boolean {
    const count = this.countConnectionsForServer(serverUuid);
    if (count >= this.maxConnectionsPerServer) {
      logger.warn(
        `Per-server connection limit reached for ${serverUuid}: ${count}/${this.maxConnectionsPerServer}`,
      );
      return false;
    }
    return true;
  }

  /**
   * Find the oldest active connection for a server UUID (for reuse when at cap)
   */
  private findOldestActiveConnectionForServer(
    serverUuid: string,
  ): ConnectedClient | undefined {
    let oldestSessionId: string | undefined;
    let oldestTimestamp = Infinity;

    for (const [sessionId, sessionServers] of Object.entries(
      this.activeSessions,
    )) {
      const candidate = sessionServers[serverUuid];
      if (candidate && !candidate.evictedForOAuthRefresh) {
        const timestamp = this.sessionTimestamps[sessionId] || Infinity;
        if (timestamp < oldestTimestamp) {
          oldestTimestamp = timestamp;
          oldestSessionId = sessionId;
        }
      }
    }

    if (oldestSessionId) {
      return this.activeSessions[oldestSessionId]?.[serverUuid];
    }
    return undefined;
  }

  /**
   * When the global physical connection cap is reached during an active
   * getSession() call, evict one unused pre-warmed idle connection belonging
   * to another server (not referenced by any active session) to free a slot.
   * Prefers evicting an idle standby for a server that already has active
   * connections so a server with zero connections isn't starved by warm spares.
   */
  private async evictIdleConnectionForCapacity(
    excludeServerUuid: string,
  ): Promise<boolean> {
    const isClientReferencedByActive = (
      serverUuid: string,
      client: ConnectedClient,
    ): boolean =>
      Object.values(this.activeSessions).some(
        (servers) => servers[serverUuid] === client,
      );

    const serverHasActiveConnection = (serverUuid: string): boolean =>
      Object.values(this.activeSessions).some((servers) =>
        Boolean(servers[serverUuid]),
      );

    let preferredCandidate: [string, ConnectedClient] | undefined;
    let fallbackCandidate: [string, ConnectedClient] | undefined;

    for (const [candidateUuid, idleClient] of Object.entries(
      this.idleSessions,
    )) {
      if (candidateUuid === excludeServerUuid) continue;
      if (isClientReferencedByActive(candidateUuid, idleClient)) continue;

      if (serverHasActiveConnection(candidateUuid)) {
        preferredCandidate = [candidateUuid, idleClient];
        break;
      }
      if (!fallbackCandidate) {
        fallbackCandidate = [candidateUuid, idleClient];
      }
    }

    const victim = preferredCandidate ?? fallbackCandidate;
    if (!victim) {
      return false;
    }

    const [victimUuid, victimClient] = victim;
    // Detach synchronously before awaiting cleanup so concurrent callers see
    // the freed capacity and cannot convert this doomed idle client.
    delete this.idleSessions[victimUuid];

    logger.warn(
      `Global connection cap reached (${this.maxTotalConnections}); evicting unused idle connection for server ${victimUuid} to make room for ${excludeServerUuid}`,
    );

    try {
      await victimClient.cleanup();
    } catch (error) {
      logger.error(
        `Error cleaning up evicted idle connection for server ${victimUuid}:`,
        error,
      );
    }

    return true;
  }

  /**
   * Get or create a session for a specific MCP server
   */
  async getSession(
    sessionId: string,
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
    options?: ConnectMetaMcpClientOptions,
  ): Promise<ConnectedClient | undefined> {
    let effectiveParams = params;
    const latestRefresh = this.latestRefreshedOAuthTokens[serverUuid];
    if (latestRefresh) {
      const incomingToken = params.oauth_tokens?.access_token;
      if (!incomingToken) {
        delete this.latestRefreshedOAuthTokens[serverUuid];
      } else if (latestRefresh.supersededAccessTokens.has(incomingToken)) {
        effectiveParams = {
          ...params,
          oauth_tokens: latestRefresh.tokens,
        };
      } else if (incomingToken !== latestRefresh.tokens.access_token) {
        // DB/UI moved to an even newer token (e.g. manual re-auth).
        delete this.latestRefreshedOAuthTokens[serverUuid];
      }
    }

    // Update server params cache
    this.serverParamsCache[serverUuid] = effectiveParams;

    // Check if we already have an active session for this sessionId and server
    if (this.activeSessions[sessionId]?.[serverUuid]) {
      // Touch timestamp on every access so SESSION_LIFETIME acts as idle timeout, not hard TTL
      this.sessionTimestamps[sessionId] = Date.now();
      return this.activeSessions[sessionId][serverUuid];
    }

    // Initialize session if it doesn't exist
    if (!this.activeSessions[sessionId]) {
      this.activeSessions[sessionId] = {};
      this.sessionToServers[sessionId] = new Set();
      this.sessionTimestamps[sessionId] = Date.now();
    }

    const requiresForwardedHeaders =
      serverRequiresForwardedHeaders(effectiveParams);

    // Check if we have an idle session for this server that we can convert.
    // Skip idle reuse for servers with forward_headers since each client may
    // need unique credentials forwarded to the backend MCP server.
    if (!requiresForwardedHeaders) {
      const idleClient = this.idleSessions[serverUuid];
      if (idleClient) {
        // Convert idle session to active session
        delete this.idleSessions[serverUuid];
        this.activeSessions[sessionId][serverUuid] = idleClient;
        this.sessionToServers[sessionId].add(serverUuid);

        logger.info(
          `Converted idle session to active for server ${serverUuid}, session ${sessionId}`,
        );

        // Create a new idle session to replace the one we just used (ASYNC - NON-BLOCKING)
        this.createIdleSessionAsync(serverUuid, effectiveParams, namespaceUuid);

        return idleClient;
      }
    }

    // No idle session available — check per-server cap before spawning.
    // Never reuse connections across sessions for forward_headers servers
    // (would mix per-client forwarded credentials), and never bypass the cap.
    if (!this.canCreateConnectionForServer(serverUuid)) {
      if (requiresForwardedHeaders) {
        logger.warn(
          `Per-server connection limit reached for ${serverUuid} with forward_headers enabled; refusing cross-session reuse`,
        );
        return undefined;
      }
      // At cap: reuse the oldest active connection instead of spawning
      const reusable = this.findOldestActiveConnectionForServer(serverUuid);
      if (reusable) {
        logger.info(
          `Reusing existing connection for server ${serverUuid} (at per-server cap ${this.maxConnectionsPerServer})`,
        );
        this.activeSessions[sessionId][serverUuid] = reusable;
        this.sessionToServers[sessionId].add(serverUuid);
        return reusable;
      }
      return undefined;
    }

    // If the global physical connection cap is reached, prefer reusing an
    // existing active connection for this server (only when no per-client
    // headers are forwarded), or evict one unused idle standby from another
    // server so an active request (e.g. post-OAuth-eviction recovery) is never
    // starved.
    if (!this.canCreateConnection()) {
      if (!requiresForwardedHeaders) {
        const reusable = this.findOldestActiveConnectionForServer(serverUuid);
        if (reusable) {
          logger.info(
            `Reusing existing connection for server ${serverUuid} (global connection cap ${this.maxTotalConnections} reached)`,
          );
          this.activeSessions[sessionId][serverUuid] = reusable;
          this.sessionToServers[sessionId].add(serverUuid);
          return reusable;
        }
      }

      await this.evictIdleConnectionForCapacity(serverUuid);

      // Re-check after awaiting eviction: session could have been populated or
      // cleaned up concurrently.
      if (!this.activeSessions[sessionId]) {
        return undefined;
      }
      if (this.activeSessions[sessionId][serverUuid]) {
        return this.activeSessions[sessionId][serverUuid];
      }

      // Atomically re-check both per-server and global caps before reserving
      // capacity; another concurrent caller may have claimed the freed slot, or
      // no unused idle standby may have existed to evict.
      if (!this.canCreateConnectionForServer(serverUuid)) {
        if (!requiresForwardedHeaders) {
          const reusable = this.findOldestActiveConnectionForServer(serverUuid);
          if (reusable) {
            logger.info(
              `Reusing existing connection for server ${serverUuid} (at per-server cap ${this.maxConnectionsPerServer})`,
            );
            this.activeSessions[sessionId][serverUuid] = reusable;
            this.sessionToServers[sessionId].add(serverUuid);
            return reusable;
          }
        }
        return undefined;
      }

      if (!this.canCreateConnection()) {
        if (!requiresForwardedHeaders) {
          const reusable = this.findOldestActiveConnectionForServer(serverUuid);
          if (reusable) {
            logger.info(
              `Reusing existing connection for server ${serverUuid} (global connection cap ${this.maxTotalConnections} reached)`,
            );
            this.activeSessions[sessionId][serverUuid] = reusable;
            this.sessionToServers[sessionId].add(serverUuid);
            return reusable;
          }
        }
        return undefined;
      }
    }

    // Reserve capacity synchronously before awaiting connectMetaMcpClient() so
    // concurrent getSession() calls observe this in-flight connection in both
    // per-server and global counts.
    const releaseReservation = this.reserveActiveConnectionSlot(serverUuid);

    let connectParams = effectiveParams;
    let connectOptions = options;
    let newClient: ConnectedClient | undefined;

    try {
      newClient = await this.createNewConnection(
        connectParams,
        namespaceUuid,
        connectOptions,
        true,
      );
      if (!newClient) {
        return undefined;
      }

      // If a concurrent OAuth refresh rotated tokens while createNewConnection()
      // was awaiting, discard the connection opened with the superseded token
      // and reconnect once with the freshly-rotated tokens under the same slot.
      const postConnectRefresh = this.latestRefreshedOAuthTokens[serverUuid];
      if (
        postConnectRefresh &&
        newClient.oauthAccessToken &&
        newClient.oauthAccessToken !== postConnectRefresh.tokens.access_token &&
        postConnectRefresh.supersededAccessTokens.has(
          newClient.oauthAccessToken,
        )
      ) {
        newClient.cleanup().catch((error) => {
          logger.error(
            `Error cleaning up superseded-token connection for server ${connectParams.uuid}:`,
            error,
          );
        });
        connectParams = {
          ...connectParams,
          oauth_tokens: postConnectRefresh.tokens,
        };
        connectOptions = { ...connectOptions, skipRefreshOn401: true };
        this.serverParamsCache[serverUuid] = connectParams;
        newClient = await this.createNewConnection(
          connectParams,
          namespaceUuid,
          connectOptions,
          true,
        );
        if (!newClient) {
          return undefined;
        }
      }

      // Re-check after the async gap: the session may have been cleaned up while
      // we were awaiting createNewConnection(). Avoid throwing or leaking it.
      if (!this.activeSessions[sessionId]) {
        if (
          !serverRequiresForwardedHeaders(connectParams) &&
          !this.idleSessions[serverUuid]
        ) {
          this.idleSessions[serverUuid] = newClient;
        } else {
          newClient.cleanup().catch((error) => {
            logger.error(
              `Error cleaning up orphaned connection for closed session ${sessionId} / server ${connectParams.uuid}:`,
              error,
            );
          });
        }
        return undefined;
      }

      // Re-check after the async gap: a concurrent getSession() call for the same
      // (sessionId, serverUuid) pair may have stored a connection while we were awaiting
      // createNewConnection(). If so, discard ours to avoid leaking the spawned process.
      if (this.activeSessions[sessionId][serverUuid]) {
        newClient.cleanup().catch((error) => {
          logger.error(
            `Error cleaning up duplicate connection for server ${connectParams.uuid}:`,
            error,
          );
        });
        return this.activeSessions[sessionId][serverUuid];
      }

      // Register the client BEFORE releasing the reservation synchronously so
      // there is no empty capacity window between releasing the slot and
      // recording the client, and no double-counting when pre-warming idle below.
      this.activeSessions[sessionId][serverUuid] = newClient;
      this.sessionToServers[sessionId].add(serverUuid);
      releaseReservation();
    } finally {
      releaseReservation();
    }

    logger.info(
      `Created new active session for server ${serverUuid}, session ${sessionId}`,
    );

    // Only pre-warm idle pool for servers that don't require forwarded headers.
    // Idle sessions are created without per-client headers, so they can't be
    // reused when per-client header forwarding is configured.
    if (!serverRequiresForwardedHeaders(connectParams)) {
      this.createIdleSessionAsync(serverUuid, connectParams, namespaceUuid);
    }

    return newClient;
  }

  /**
   * Create a new connection for a server
   */
  private async createNewConnection(
    params: ServerParameters,
    namespaceUuid?: string,
    options?: ConnectMetaMcpClientOptions,
    alreadyReservedPendingSlot: boolean = false,
  ): Promise<ConnectedClient | undefined> {
    // Check connection limit before attempting to create
    if (!this.canCreateConnection(alreadyReservedPendingSlot ? 1 : 0)) {
      logger.warn(
        `Skipping connection for server ${params.name} (${params.uuid}) - connection limit reached`,
      );
      return undefined;
    }

    logger.info(
      `Creating new connection for server ${params.name} (${params.uuid}) with namespace: ${namespaceUuid || "none"}`,
    );
    metamcpLogStore.addLog(
      params.name,
      "info",
      `Creating new connection for namespace ${namespaceUuid || "none"}`,
    );

    const connectedClient = await connectMetaMcpClient(
      params,
      (exitCode, signal) => {
        logger.info(
          `Crash handler callback called for server ${params.name} (${params.uuid}) with namespace: ${namespaceUuid || "none"}`,
        );

        // Handle process crash - always set up crash handler
        if (namespaceUuid) {
          // If we have a namespace context, use it
          this.handleServerCrash(
            params.uuid,
            namespaceUuid,
            exitCode,
            signal,
          ).catch((error) => {
            logger.error(
              `Error handling server crash for ${params.uuid} in ${namespaceUuid}:`,
              error,
            );
          });
        } else {
          // If no namespace context, still track the crash globally
          this.handleServerCrashWithoutNamespace(
            params.uuid,
            exitCode,
            signal,
          ).catch((error) => {
            logger.error(
              `Error handling server crash for ${params.uuid} (no namespace):`,
              error,
            );
          });
        }
      },
      options,
    );
    if (!connectedClient) {
      return undefined;
    }

    if (
      !connectedClient.oauthAccessToken &&
      params.oauth_tokens?.access_token
    ) {
      connectedClient.oauthAccessToken = params.oauth_tokens.access_token;
    }

    return connectedClient;
  }

  /**
   * Create an idle session for a server (blocking version for initial setup)
   */
  private async createIdleSession(
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
  ): Promise<void> {
    // Don't create if we already have an idle session or are already creating one.
    // Both checks are synchronous (before any await) so they act as a pre-await
    // mutex, matching the pattern used by createIdleSessionAsync.
    if (
      this.idleSessions[serverUuid] ||
      this.creatingIdleSessions.has(serverUuid)
    ) {
      return;
    }

    // Don't create if at per-server cap or global cap
    if (
      !this.canCreateConnectionForServer(serverUuid) ||
      !this.canCreateConnection()
    ) {
      return;
    }

    this.creatingIdleSessions.add(serverUuid);
    const generation = this.idleSessionGenerations[serverUuid] ?? 0;

    try {
      const newClient = await this.createNewConnection(
        params,
        namespaceUuid,
        undefined,
        true,
      );
      if (newClient) {
        const currentGeneration = this.idleSessionGenerations[serverUuid] ?? 0;
        if (
          !this.idleSessions[serverUuid] &&
          currentGeneration === generation
        ) {
          this.idleSessions[serverUuid] = newClient;
          logger.info(`Created idle session for server ${serverUuid}`);
          metamcpLogStore.addLog(
            params.name,
            "info",
            `Created idle session for server ${serverUuid}`,
          );
        } else {
          // Either a concurrent call already stored an idle session, or
          // invalidateIdleSession() bumped the generation while we were awaiting,
          // meaning our result is stale. Discard it.
          newClient.cleanup().catch((error) => {
            logger.error(
              `Error cleaning up duplicate idle session for ${serverUuid}:`,
              error,
            );
          });
        }
      }
    } finally {
      // Only release the guard if we're still the current creation for this
      // server. If the generation was bumped while we were awaiting (e.g. by
      // invalidateIdleSession), the guard now belongs to the newer creation
      // and must not be removed here.
      if ((this.idleSessionGenerations[serverUuid] ?? 0) === generation) {
        this.creatingIdleSessions.delete(serverUuid);
      }
    }
  }

  /**
   * Create an idle session for a server asynchronously (non-blocking)
   */
  private createIdleSessionAsync(
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
  ): void {
    // Don't create if we already have an idle session or are already creating one
    if (
      this.idleSessions[serverUuid] ||
      this.creatingIdleSessions.has(serverUuid)
    ) {
      return;
    }

    // Check per-server and global cap before spawning a background idle
    if (
      !this.canCreateConnectionForServer(serverUuid) ||
      !this.canCreateConnection()
    ) {
      return;
    }

    // Mark that we're creating an idle session for this server
    this.creatingIdleSessions.add(serverUuid);
    const generation = this.idleSessionGenerations[serverUuid] ?? 0;

    // Create the session in the background (fire and forget)
    this.createNewConnection(params, namespaceUuid, undefined, true)
      .then((newClient) => {
        const currentGeneration = this.idleSessionGenerations[serverUuid] ?? 0;
        if (
          newClient &&
          !this.idleSessions[serverUuid] &&
          currentGeneration === generation
        ) {
          this.idleSessions[serverUuid] = newClient;
          logger.info(
            `Created background idle session for server [${params.name}] ${serverUuid}`,
          );
          metamcpLogStore.addLog(
            params.name,
            "info",
            `Created background idle session for server ${serverUuid}`,
          );
          if (namespaceUuid) {
            this.setBackgroundIdleSessionsByNamespace(
              namespaceUuid,
              new Map().set("status", "created"),
            );
          }
        } else if (newClient) {
          // Either we already have an idle session, or invalidateIdleSession()
          // bumped the generation while we were awaiting (stale result). Discard it.
          newClient.cleanup().catch((error) => {
            logger.error(
              `Error cleaning up extra idle session for ${serverUuid}:`,
              error,
            );
          });
        }
      })
      .catch((error) => {
        logger.error(
          `Error creating background idle session for ${serverUuid}:`,
          error,
        );
      })
      .finally(() => {
        // Only release the guard if we're still the current creation for this
        // server. If the generation was bumped while we were awaiting (e.g. by
        // invalidateIdleSession), the guard now belongs to the newer creation
        // and must not be removed here.
        if ((this.idleSessionGenerations[serverUuid] ?? 0) === generation) {
          this.creatingIdleSessions.delete(serverUuid);
        }
      });
  }

  /**
   * Ensure idle sessions exist for all servers
   */
  async ensureIdleSessions(
    serverParams: Record<string, ServerParameters>,
    namespaceUuid?: string,
  ): Promise<void> {
    const promises = Object.entries(serverParams).map(
      async ([uuid, params]) => {
        if (!this.idleSessions[uuid]) {
          await this.createIdleSession(uuid, params, namespaceUuid);
        }
      },
    );

    await Promise.allSettled(promises);
  }

  /**
   * Cleanup a session by sessionId.
   * Recycles healthy connections back to the idle pool instead of destroying them.
   */
  async cleanupSession(sessionId: string): Promise<void> {
    const activeSession = this.activeSessions[sessionId];
    if (!activeSession) {
      return;
    }

    // Detach the public session synchronously, before any client cleanup can
    // yield. The per-server cap may assign the same ConnectedClient to more
    // than one public session, so this map is an ownership graph rather than
    // a one-session/one-client relationship. Detaching first makes concurrent
    // DELETEs observe a single, current set of remaining owners and also makes
    // a repeated DELETE a no-op while teardown is still in progress.
    delete this.activeSessions[sessionId];
    delete this.sessionTimestamps[sessionId];
    delete this.sessionToServers[sessionId];

    let recycled = 0;
    let destroyed = 0;
    let borrowed = 0;
    const cleanupPromises: Promise<void>[] = [];

    // Decide ownership for every connection without awaiting. This prevents
    // two concurrent cleanups from both deciding that they own the last
    // reference after one of them pauses on an earlier, slow teardown.
    for (const [serverUuid, client] of Object.entries(activeSession)) {
      const stillActive = Object.values(this.activeSessions).some(
        (servers) => servers[serverUuid] === client,
      );

      if (stillActive) {
        // Repair a legacy duplicate idle alias if one exists. A client that is
        // still active must not be handed to a third session as idle.
        if (this.idleSessions[serverUuid] === client) {
          delete this.idleSessions[serverUuid];
        }
        borrowed++;
      } else if (!this.idleSessions[serverUuid]) {
        // No idle session for this server — recycle the connection
        this.idleSessions[serverUuid] = client;
        recycled++;
        logger.info(
          `Recycled active connection for server ${serverUuid} to idle pool (session ${sessionId})`,
        );
      } else if (this.idleSessions[serverUuid] !== client) {
        // Already have an idle session — destroy the extra
        cleanupPromises.push(
          (async () => {
            try {
              await client.cleanup();
            } catch (error) {
              logger.error(
                `Error cleaning up extra connection for server ${serverUuid}:`,
                error,
              );
            }
          })(),
        );
        destroyed++;
      } else {
        // A previous owner already retained this exact client as idle.
        recycled++;
      }
    }

    await Promise.allSettled(cleanupPromises);

    logger.info(
      `Cleaned up session ${sessionId} (borrowed: ${borrowed}, recycled: ${recycled}, destroyed: ${destroyed})`,
    );
  }

  /**
   * Cleanup all sessions
   */
  async cleanupAll(): Promise<void> {
    // Cleanup all active sessions
    const activeSessionIds = Object.keys(this.activeSessions);
    await Promise.allSettled(
      activeSessionIds.map((sessionId) => this.cleanupSession(sessionId)),
    );

    // Cleanup all idle sessions
    await Promise.allSettled(
      Object.entries(this.idleSessions).map(async ([_uuid, client]) => {
        await client.cleanup();
      }),
    );

    // Clear all state
    this.idleSessions = {};
    this.activeSessions = {};
    this.sessionToServers = {};
    this.sessionTimestamps = {};
    this.serverParamsCache = {};

    // Bump all known generations (never reset to {}) so any in-flight idle
    // creation that started before cleanupAll() resolves with a stale value
    // and discards itself. Cover both tracked entries and UUIDs that are only
    // in creatingIdleSessions (which default to 0 and have no map entry yet).
    for (const uuid of new Set([
      ...Object.keys(this.idleSessionGenerations),
      ...this.creatingIdleSessions,
    ])) {
      this.idleSessionGenerations[uuid] =
        (this.idleSessionGenerations[uuid] ?? 0) + 1;
    }
    this.creatingIdleSessions.clear();
    this.creatingActiveConnectionsByServer = {};
    this.creatingActiveConnectionsTotal = 0;
    this.inFlightOAuthRecoveries.clear();
    this.latestRefreshedOAuthTokens = {};

    // Clear cleanup timer
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }

    // Clear health check timer
    if (this.healthCheckTimer) {
      clearInterval(this.healthCheckTimer);
      this.healthCheckTimer = null;
    }

    logger.info("Cleaned up all MCP server pool sessions");
  }

  /**
   * Get pool status for monitoring
   */
  getPoolStatus(): McpServerPoolStatus {
    const idle = Object.keys(this.idleSessions).length;
    const uniqueActiveClients = new Set<ConnectedClient>();
    for (const sessionServers of Object.values(this.activeSessions)) {
      for (const client of Object.values(sessionServers)) {
        uniqueActiveClients.add(client);
      }
    }
    const active = uniqueActiveClients.size;

    // Calculate per-server breakdown
    const perServerCounts: Record<string, number> = {};
    for (const serverUuid of Object.keys(this.serverParamsCache)) {
      perServerCounts[serverUuid] = this.countConnectionsForServer(serverUuid);
    }

    return {
      idle,
      active,
      activeSessionIds: Object.keys(this.activeSessions),
      idleServerUuids: Object.keys(this.idleSessions),
      perServerCounts,
      maxConnectionsPerServer: this.maxConnectionsPerServer,
    };
  }

  /**
   * Get total unique physical connection count (idle + active + pending).
   * Deduplicates ConnectedClient references shared across active sessions so
   * session aliasing at per-server cap cannot falsely exhaust maxTotalConnections.
   */
  private getTotalConnectionCount(): number {
    const uniqueClients = new Set<ConnectedClient>();

    for (const client of Object.values(this.idleSessions)) {
      uniqueClients.add(client);
    }

    for (const sessionServers of Object.values(this.activeSessions)) {
      for (const client of Object.values(sessionServers)) {
        uniqueClients.add(client);
      }
    }

    return (
      uniqueClients.size +
      this.creatingIdleSessions.size +
      this.creatingActiveConnectionsTotal
    );
  }

  /**
   * Check if we can create a new connection (respects maxTotalConnections limit).
   * `reservedSlots` subtracts slots already accounted for by the caller (e.g., an
   * in-flight entry in `creatingIdleSessions`).
   */
  private canCreateConnection(reservedSlots: number = 0): boolean {
    const total = Math.max(0, this.getTotalConnectionCount() - reservedSlots);
    if (total >= this.maxTotalConnections) {
      logger.warn(
        `Connection limit reached: ${total}/${this.maxTotalConnections}. Refusing to create new connection.`,
      );
      return false;
    }
    return true;
  }

  /**
   * Get active session connections for a specific session (for debugging/monitoring)
   */
  getSessionConnections(
    sessionId: string,
  ): Record<string, ConnectedClient> | undefined {
    return this.activeSessions[sessionId];
  }

  /**
   * Get all active session IDs (for debugging/monitoring)
   */
  getActiveSessionIds(): string[] {
    return Object.keys(this.activeSessions);
  }

  /**
   * Get background idle sessions by namespace
   */
  getBackgroundIdleSessionsByNamespace(): Map<string, Map<string, unknown>> {
    return this.backgroundIdleSessionsByNamespace;
  }

  /**
   * Set background idle sessions by namespace
   */
  setBackgroundIdleSessionsByNamespace(
    namespaceUuid: string,
    options: Map<string, unknown>,
  ): void {
    this.backgroundIdleSessionsByNamespace.set(namespaceUuid, options);
  }

  /**
   * Drop the pooled backend connection(s) for a given serverUuid.
   *
   * Used when a backend MCP server reports our Mcp-Session-Id is unknown
   * or our transport is dead (e.g. after the backend container restarts and
   * loses its in-memory session registry, or a Watchtower swap kills the
   * socket). No replacement is created here; the next `getSession` call
   * establishes a fresh connection (and therefore a fresh backend session)
   * on demand.
   *
   * The invalidation CASCADES across every session's slot for the affected
   * serverUuid, not just the triggering session's slot, plus the idle slot.
   * When a backend container restarts, EVERY cached ConnectedClient for that
   * serverUuid is dead — stale clients left in sibling sessions' slots for
   * the same backend would defeat a single-slot invalidation: a later
   * `getSession` for one of those siblings would hand back a dead client and
   * the retry would fail with the same envelope that triggered recovery. So
   * we drop them all.
   */
  async invalidateServerConnection(
    sessionId: string,
    serverUuid: string,
    staleClient?: ConnectedClient,
  ): Promise<void> {
    if (staleClient) {
      const hasStaleInActive = Object.values(this.activeSessions).some(
        (servers) => servers[serverUuid] === staleClient,
      );
      const hasStaleInIdle = this.idleSessions[serverUuid] === staleClient;
      const hasAnySlot =
        Boolean(this.idleSessions[serverUuid]) ||
        Object.values(this.activeSessions).some((servers) =>
          Boolean(servers[serverUuid]),
        );
      if (hasAnySlot && !hasStaleInActive && !hasStaleInIdle) {
        logger.info(
          `Skipping pool invalidation for ${serverUuid} (session ${sessionId}): stale client was already replaced`,
        );
        return;
      }
    }

    // Collect every doomed ConnectedClient across all active sessions plus
    // the idle slot, dropping the map entries as we go. Deduplicate with a Set
    // so a client shared via per-server cap is only cleaned up once.
    const doomedClients = new Set<ConnectedClient>();

    for (const [sid, sessionServers] of Object.entries(this.activeSessions)) {
      const cachedClient = sessionServers[serverUuid];
      if (!cachedClient) {
        continue;
      }
      doomedClients.add(cachedClient);
      delete sessionServers[serverUuid];
      this.sessionToServers[sid]?.delete(serverUuid);
    }

    const idleClient = this.idleSessions[serverUuid];
    if (idleClient) {
      doomedClients.add(idleClient);
      delete this.idleSessions[serverUuid];
    }

    // Bump idle generation and drop the in-flight idle-creation guard so any
    // pre-invalidation idle creation discards its stale result and recovery's
    // getSession call isn't blocked from spawning a fresh connection.
    this.idleSessionGenerations[serverUuid] =
      (this.idleSessionGenerations[serverUuid] ?? 0) + 1;
    this.creatingIdleSessions.delete(serverUuid);

    for (const client of doomedClients) {
      client.evictedForOAuthRefresh = true;
    }

    await Promise.all(
      Array.from(doomedClients).map(async (client) => {
        try {
          await client.cleanup();
        } catch (error) {
          logger.error(
            `Error cleaning up invalidated connection for ${serverUuid}:`,
            error,
          );
        }
      }),
    );

    if (doomedClients.size > 0) {
      logger.warn(
        `Invalidated ${doomedClients.size} pooled backend connection(s) for server ${serverUuid} ` +
          `(triggered by session ${sessionId}; cascaded across every active + idle slot for this serverUuid)`,
      );
    } else {
      logger.warn(
        `Invalidated pooled backend connection for server ${serverUuid} (session ${sessionId}) — no clients were cached`,
      );
    }
  }

  /**
   * Invalidate pooled connections only if the caller's staleClient is still
   * cached (or no replacement exists yet). Prevents a late error on an evicted
   * client reference from tearing down a fresh replacement connection.
   */
  async invalidateStaleServerConnection(
    sessionId: string,
    serverUuid: string,
    staleClient: ConnectedClient,
  ): Promise<void> {
    await this.invalidateServerConnection(sessionId, serverUuid, staleClient);
  }

  /**
   * Drop only pooled connections for `serverUuid` whose OAuth access_token is
   * stale compared to `newAccessToken`. Any connection already built with
   * `newAccessToken` is preserved.
   */
  private async invalidateStaleOAuthConnections(
    serverUuid: string,
    newAccessToken: string,
  ): Promise<void> {
    const doomedClients = new Set<ConnectedClient>();

    for (const [sid, sessionServers] of Object.entries(this.activeSessions)) {
      const cachedClient = sessionServers[serverUuid];
      if (!cachedClient || cachedClient.oauthAccessToken === newAccessToken) {
        continue;
      }
      doomedClients.add(cachedClient);
      delete sessionServers[serverUuid];
      this.sessionToServers[sid]?.delete(serverUuid);
    }

    const idleClient = this.idleSessions[serverUuid];
    if (idleClient && idleClient.oauthAccessToken !== newAccessToken) {
      doomedClients.add(idleClient);
      delete this.idleSessions[serverUuid];
    }

    this.idleSessionGenerations[serverUuid] =
      (this.idleSessionGenerations[serverUuid] ?? 0) + 1;
    this.creatingIdleSessions.delete(serverUuid);

    for (const client of doomedClients) {
      client.evictedForOAuthRefresh = true;
    }

    await Promise.all(
      Array.from(doomedClients).map(async (client) => {
        try {
          await client.cleanup();
        } catch (error) {
          logger.error(
            `Error cleaning up stale OAuth connection for server ${serverUuid}:`,
            error,
          );
        }
      }),
    );

    if (doomedClients.size > 0) {
      logger.info(
        `[oauth] invalidated ${doomedClients.size} stale pooled connection(s) for server ${serverUuid} ` +
          `(access_token=${redactToken(newAccessToken)})`,
      );
    }
  }

  /**
   * Single-flight OAuth 401 recovery per serverUuid:
   * refreshes upstream tokens (or reuses already-rotated tokens in oauth_sessions)
   * and evicts stale pooled active/idle connections for the server.
   */
  async recoverOAuthForServer(
    serverUuid: string,
    params: ServerParameters,
    staleClient?: ConnectedClient,
  ): Promise<OAuthServerRecoveryResult> {
    const toOAuthTokens = (
      tokens: NonNullable<RefreshResult["tokens"]>,
    ): NonNullable<ServerParameters["oauth_tokens"]> => ({
      access_token: tokens.access_token,
      token_type: tokens.token_type,
      expires_in: tokens.expires_in,
      scope: typeof tokens.scope === "string" ? tokens.scope : undefined,
      refresh_token:
        typeof tokens.refresh_token === "string"
          ? tokens.refresh_token
          : undefined,
    });

    let inFlight = this.inFlightOAuthRecoveries.get(serverUuid);
    if (!inFlight) {
      const staleAccessToken =
        staleClient?.oauthAccessToken ?? params.oauth_tokens?.access_token;

      inFlight = (async () => {
        try {
          const { tryRefreshUpstreamTokens } =
            await import("../oauth-upstream/refresh-on-401");
          const refresh = await tryRefreshUpstreamTokens(
            {
              uuid: serverUuid,
              name: params.name,
              url: params.url,
            },
            { staleAccessToken },
          );

          if (refresh.status === "refreshed" && refresh.tokens) {
            const oauthTokens = toOAuthTokens(refresh.tokens);
            const existing = this.latestRefreshedOAuthTokens[serverUuid];
            const superseded = new Set<string>(
              existing?.supersededAccessTokens,
            );
            if (
              existing?.tokens.access_token &&
              existing.tokens.access_token !== oauthTokens.access_token
            ) {
              superseded.add(existing.tokens.access_token);
            }
            if (
              staleAccessToken &&
              staleAccessToken !== oauthTokens.access_token
            ) {
              superseded.add(staleAccessToken);
            }
            superseded.delete(oauthTokens.access_token);
            while (superseded.size > 16) {
              const oldest = superseded.values().next().value;
              if (oldest === undefined) break;
              superseded.delete(oldest);
            }
            this.latestRefreshedOAuthTokens[serverUuid] = {
              supersededAccessTokens: superseded,
              tokens: oauthTokens,
            };
            if (this.serverParamsCache[serverUuid]) {
              this.serverParamsCache[serverUuid] = {
                ...this.serverParamsCache[serverUuid],
                oauth_tokens: oauthTokens,
              };
            }
            await this.invalidateStaleOAuthConnections(
              serverUuid,
              oauthTokens.access_token,
            );
          }

          return refresh;
        } finally {
          this.inFlightOAuthRecoveries.delete(serverUuid);
        }
      })();

      this.inFlightOAuthRecoveries.set(serverUuid, inFlight);
    } else {
      logger.info(
        `[oauth] runtime 401 recovery already in flight for server ${serverUuid}; joining`,
      );
    }

    const refresh = await inFlight;
    if (refresh.status === "refreshed" && refresh.tokens) {
      return {
        recovered: true,
        refresh,
        oauthTokens: toOAuthTokens(refresh.tokens),
      };
    }

    return {
      recovered: false,
      refresh,
    };
  }

  /**
   * Invalidate and refresh idle session for a specific server
   * This should be called when a server's parameters (command, args, etc.) change
   */
  async invalidateIdleSession(
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
  ): Promise<void> {
    logger.info(`Invalidating idle session for server ${serverUuid}`);

    // Update server params cache
    this.serverParamsCache[serverUuid] = params;

    // Cleanup existing idle session if it exists
    const existingIdleSession = this.idleSessions[serverUuid];
    if (existingIdleSession) {
      try {
        await existingIdleSession.cleanup();
        logger.info(
          `Cleaned up existing idle session for server ${serverUuid}`,
        );
      } catch (error) {
        logger.error(
          `Error cleaning up existing idle session for server ${serverUuid}:`,
          error,
        );
      }
      delete this.idleSessions[serverUuid];
    }

    // Bump the generation before clearing the in-progress guard so any
    // in-flight createIdleSession / createIdleSessionAsync that resolves
    // after this point will see a stale generation and discard its result.
    this.idleSessionGenerations[serverUuid] =
      (this.idleSessionGenerations[serverUuid] ?? 0) + 1;
    this.creatingIdleSessions.delete(serverUuid);

    // Create a new idle session with updated parameters
    await this.createIdleSession(serverUuid, params, namespaceUuid);
  }

  /**
   * Invalidate and refresh idle sessions for multiple servers
   */
  async invalidateIdleSessions(
    serverParams: Record<string, ServerParameters>,
    namespaceUuid?: string,
  ): Promise<void> {
    const promises = Object.entries(serverParams).map(([serverUuid, params]) =>
      this.invalidateIdleSession(serverUuid, params, namespaceUuid),
    );

    await Promise.allSettled(promises);
  }

  /**
   * Clean up idle session for a specific server without creating a new one
   * This should be called when a server is being deleted
   */
  async cleanupIdleSession(serverUuid: string): Promise<void> {
    logger.info(`Cleaning up idle session for server ${serverUuid}`);

    // Cleanup existing idle session if it exists
    const existingIdleSession = this.idleSessions[serverUuid];
    if (existingIdleSession) {
      try {
        await existingIdleSession.cleanup();
        logger.info(`Cleaned up idle session for server ${serverUuid}`);
      } catch (error) {
        logger.error(
          `Error cleaning up idle session for server ${serverUuid}:`,
          error,
        );
      }
      delete this.idleSessions[serverUuid];
    }

    // Bump rather than delete the generation entry. Deleting would reset the
    // effective value to 0 (via the ?? 0 default), which could spuriously match
    // an in-flight creation that also captured 0 before this cleanup ran,
    // allowing a stale subprocess to repopulate idleSessions after the server
    // was removed.
    this.idleSessionGenerations[serverUuid] =
      (this.idleSessionGenerations[serverUuid] ?? 0) + 1;
    this.creatingIdleSessions.delete(serverUuid);

    // Remove from server params cache and refreshed OAuth cache
    delete this.serverParamsCache[serverUuid];
    delete this.latestRefreshedOAuthTokens[serverUuid];
  }

  /**
   * Ensure idle session exists for a newly created server
   * This should be called when a new server is created
   */
  async ensureIdleSessionForNewServer(
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
  ): Promise<void> {
    logger.info(`Ensuring idle session exists for new server ${serverUuid}`);

    // Update server params cache
    this.serverParamsCache[serverUuid] = params;

    // Only create if we don't already have one
    if (
      !this.idleSessions[serverUuid] &&
      !this.creatingIdleSessions.has(serverUuid)
    ) {
      await this.createIdleSession(serverUuid, params, namespaceUuid);
    }
  }

  /**
   * Handle server process crash
   */
  async handleServerCrash(
    serverUuid: string,
    namespaceUuid: string,
    exitCode: number | null,
    signal: string | null,
  ): Promise<void> {
    logger.warn(
      `Handling server crash for ${serverUuid} in namespace ${namespaceUuid}`,
    );

    // Record the crash in the error tracker
    await serverErrorTracker.recordServerCrash(serverUuid, exitCode, signal);

    // Clean up any existing sessions for this server
    await this.cleanupServerSessions(serverUuid);
  }

  /**
   * Handle server process crash without namespace context
   * This is used when servers are created without a specific namespace
   */
  async handleServerCrashWithoutNamespace(
    serverUuid: string,
    exitCode: number | null,
    signal: string | null,
  ): Promise<void> {
    logger.warn(
      `Handling server crash for ${serverUuid} (no namespace context)`,
    );

    // Record the crash in the error tracker
    logger.info(`Recording crash for server ${serverUuid}`);
    await serverErrorTracker.recordServerCrash(serverUuid, exitCode, signal);

    // Clean up any existing sessions for this server
    await this.cleanupServerSessions(serverUuid);
  }

  /**
   * Clean up all sessions for a specific server
   */
  private async cleanupServerSessions(serverUuid: string): Promise<void> {
    // Bump generation and release the guard FIRST — before any await — so that
    // an in-flight idle creation that resolves during the cleanup below
    // sees a stale generation and discards its result instead of storing it
    // into the now-empty slot.
    this.idleSessionGenerations[serverUuid] =
      (this.idleSessionGenerations[serverUuid] ?? 0) + 1;
    this.creatingIdleSessions.delete(serverUuid);

    // Detach every idle and active slot synchronously and deduplicate shared
    // ConnectedClient instances so each crashed client is cleaned up once.
    const doomedClients = new Set<ConnectedClient>();

    const idleSession = this.idleSessions[serverUuid];
    if (idleSession) {
      doomedClients.add(idleSession);
      delete this.idleSessions[serverUuid];
    }

    for (const [sessionId, sessionServers] of Object.entries(
      this.activeSessions,
    )) {
      const activeClient = sessionServers[serverUuid];
      if (activeClient) {
        doomedClients.add(activeClient);
        delete sessionServers[serverUuid];
        this.sessionToServers[sessionId]?.delete(serverUuid);
      }
    }

    await Promise.allSettled(
      Array.from(doomedClients).map(async (client) => {
        try {
          await client.cleanup();
          logger.info(`Cleaned up session for crashed server ${serverUuid}`);
        } catch (error) {
          logger.error(
            `Error cleaning up session for crashed server ${serverUuid}:`,
            error,
          );
        }
      }),
    );
  }

  /**
   * Check if a server is in error state
   */
  async isServerInErrorState(serverUuid: string): Promise<boolean> {
    return await serverErrorTracker.isServerInErrorState(serverUuid);
  }

  /**
   * Reset error state for a server (e.g., after manual recovery)
   */
  async resetServerErrorState(serverUuid: string): Promise<void> {
    // Reset crash attempts and error status
    await serverErrorTracker.resetServerErrorState(serverUuid);

    logger.info(`Reset error state for server ${serverUuid}`);
  }

  /**
   * Start the automatic cleanup timer for expired sessions
   */
  private startCleanupTimer(): void {
    // Check for expired sessions every 5 minutes
    this.cleanupTimer = setInterval(
      async () => {
        await this.cleanupExpiredSessions();
      },
      5 * 60 * 1000,
    ); // 5 minutes
  }

  /**
   * Clean up expired sessions based on session lifetime setting
   */
  private async cleanupExpiredSessions(): Promise<void> {
    try {
      const sessionLifetime = await configService.getSessionLifetime();

      // If session lifetime is null, sessions are infinite - skip cleanup
      if (sessionLifetime === null) {
        return;
      }

      const now = Date.now();
      const expiredSessionIds: string[] = [];

      // Find expired sessions
      for (const [sessionId, timestamp] of Object.entries(
        this.sessionTimestamps,
      )) {
        if (now - timestamp > sessionLifetime) {
          expiredSessionIds.push(sessionId);
        }
      }

      // Clean up expired sessions
      if (expiredSessionIds.length > 0) {
        logger.info(
          `Cleaning up ${expiredSessionIds.length} expired MCP server pool sessions: ${expiredSessionIds.join(", ")}`,
        );

        await Promise.allSettled(
          expiredSessionIds.map((sessionId) => this.cleanupSession(sessionId)),
        );
      }
    } catch (error) {
      logger.error("Error during automatic session cleanup:", error);
    }
  }

  /**
   * Start the health check timer for idle sessions
   */
  private startHealthCheckTimer(): void {
    // Check idle session health every 60 seconds
    this.healthCheckTimer = setInterval(async () => {
      await this.checkIdleSessionHealth();
    }, 60 * 1000); // 60 seconds
  }

  /**
   * Check health of idle sessions by pinging them.
   * Dead sessions are cleaned up and recreated.
   * Servers in ERROR state whose crash counters have been reset are retried.
   */
  private async checkIdleSessionHealth(): Promise<void> {
    const serverUuids = Object.keys(this.idleSessions);

    for (const serverUuid of serverUuids) {
      const client = this.idleSessions[serverUuid];
      if (!client) continue;

      try {
        // Ping with a 5-second timeout
        await client.client.ping({ timeout: 5000 });
      } catch (error) {
        // `ping` is OPTIONAL in the MCP spec, so a backend may legitimately not
        // implement it and answer `-32601 Method not found`. That is a RESPONSE:
        // it proves the connection is alive. Only silence (a timeout) or a
        // transport failure means the session is dead.
        //   "The Model Context Protocol includes an optional ping mechanism"
        //   "Timeouts SHOULD be treated as connection failures"
        //   -- spec 2025-11-25, basic/utilities/ping
        // Without this guard the pool destroys and recreates a healthy idle
        // connection every 60s, forever, for every server that lacks `ping`.
        const pingError =
          error instanceof Error ? error.message : String(error);
        const pingCode = (error as { code?: unknown })?.code;
        if (
          pingCode === -32601 ||
          pingCode === "-32601" ||
          pingError.includes("Method not found")
        ) {
          continue;
        }
        logger.warn(
          `Idle session health check failed for server ${serverUuid}, recreating...`,
        );

        // Clean up the dead session
        try {
          await client.cleanup();
        } catch {
          // Already dead, ignore cleanup errors
        }
        delete this.idleSessions[serverUuid];

        // Reset error state so we can retry
        await serverErrorTracker.resetServerErrorState(serverUuid);

        // Recreate if we have cached params
        const params = this.serverParamsCache[serverUuid];
        if (params) {
          this.createIdleSessionAsync(serverUuid, params);
        }
      }
    }

    // Also check for servers in ERROR state that have cached params but no idle session.
    // If they were reset (e.g., on startup), we should try to recreate them.
    for (const [serverUuid, params] of Object.entries(this.serverParamsCache)) {
      if (
        !serverRequiresForwardedHeaders(params) &&
        !this.idleSessions[serverUuid] &&
        !this.creatingIdleSessions.has(serverUuid)
      ) {
        const isError =
          await serverErrorTracker.isServerInErrorState(serverUuid);
        if (!isError) {
          // Not in error and no idle session - try to create one
          this.createIdleSessionAsync(serverUuid, params);
        }
      }
    }
  }

  /**
   * Get session age in milliseconds
   */
  getSessionAge(sessionId: string): number | undefined {
    const timestamp = this.sessionTimestamps[sessionId];
    return timestamp ? Date.now() - timestamp : undefined;
  }

  /**
   * Check if a session is expired
   */
  async isSessionExpired(sessionId: string): Promise<boolean> {
    const age = this.getSessionAge(sessionId);
    if (age === undefined) return false;

    const sessionLifetime = await configService.getSessionLifetime();
    if (sessionLifetime === null) return false; // infinite sessions
    return age > sessionLifetime;
  }
}

// Create a singleton instance
export const mcpServerPool = McpServerPool.getInstance();
