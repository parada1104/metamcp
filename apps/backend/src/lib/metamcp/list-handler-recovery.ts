import { ServerParameters } from "@repo/zod-types";

import logger from "@/utils/logger";

import { isUpstreamUnauthorizedError } from "../oauth-upstream/token-exchange";
import { ConnectedClient, ConnectMetaMcpClientOptions } from "./client";
import type { OAuthServerRecoveryResult } from "./mcp-server-pool";
import { isRecoverableBackendError } from "./session-error";

/**
 * Minimal slice of McpServerPool the recovery wrapper needs. Structural
 * so tests can drive the wrapper with a fake pool.
 */
export interface RecoverySessionPool {
  invalidateServerConnection(
    sessionId: string,
    serverUuid: string,
  ): Promise<void>;
  invalidateStaleServerConnection?(
    sessionId: string,
    serverUuid: string,
    staleClient: ConnectedClient,
  ): Promise<void>;
  getSession(
    sessionId: string,
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
    options?: ConnectMetaMcpClientOptions,
  ): Promise<ConnectedClient | undefined>;
  recoverOAuthForServer?(
    serverUuid: string,
    params: ServerParameters,
    staleClient?: ConnectedClient,
  ): Promise<OAuthServerRecoveryResult>;
}

export interface RequestWithSessionRecoveryOptions<T> {
  pool: RecoverySessionPool;
  sessionId: string;
  serverUuid: string;
  params?: ServerParameters;
  /**
   * Lazy parameter resolver for runtime paths (e.g. tools/call, prompts/get,
   * resources/read) that hold a cached ConnectedClient and only want to fetch
   * server params / OAuth session state when recovery actually triggers.
   */
  resolveParams?: () => Promise<ServerParameters | undefined>;
  namespaceUuid?: string;
  /** Operation label for log lines, e.g. "tools/list". */
  operation: string;
  /** Human-readable server name for log lines. */
  serverName: string;
  /** The (possibly stale) pooled session the caller already holds. */
  session: ConnectedClient;
  /**
   * The actual backend request(s). Re-invoked at most once on a fresh
   * session if the first invocation fails with a recoverable backend
   * error (session-lost / transport-lost) or an upstream OAuth 401/403
   * error when refresh tokens are available.
   */
  attempt: (session: ConnectedClient) => Promise<T>;
  /**
   * Called when recovery swapped in a fresh session — lets the caller
   * repoint tool/prompt/resource maps to the new client.
   */
  onFreshSession?: (session: ConnectedClient) => void;
  /**
   * Whether a mid-flight disconnect triggered by concurrent OAuth eviction
   * may automatically replay `attempt`. Defaults to `false` for `tools/call`
   * (non-idempotent side-effect risk) and `true` for read operations.
   */
  retryOnEvictionDisconnect?: boolean;
}

const MAX_EVICTION_CAUSE_DEPTH = 8;

function isEvictionDisconnectError(error: unknown): boolean {
  if (isRecoverableBackendError(error)) {
    return true;
  }
  if (!error) {
    return false;
  }
  if (typeof error === "string") {
    return /Connection closed/i.test(error) || /aborted/i.test(error);
  }

  let current: unknown = error;
  let depth = 0;
  const seen = new Set<unknown>();

  while (current != null && depth < MAX_EVICTION_CAUSE_DEPTH) {
    if (seen.has(current)) {
      break;
    }
    seen.add(current);

    if (typeof current === "object") {
      const record = current as {
        name?: unknown;
        code?: unknown;
        message?: unknown;
        cause?: unknown;
      };

      if (record.name === "AbortError") {
        return true;
      }
      if (record.code === -32000 || record.code === "-32000") {
        return true;
      }

      const message =
        current instanceof Error
          ? current.message
          : typeof record.message === "string"
            ? record.message
            : "";
      if (/Connection closed/i.test(message) || /aborted/i.test(message)) {
        return true;
      }

      if ("cause" in current) {
        current = record.cause;
        depth += 1;
        continue;
      }
    }
    break;
  }

  return false;
}

/**
 * Invalidate-and-retry-once recovery cascade for runtime backend requests
 * (tools/call, tools/list, prompts/list, prompts/get, resources/list,
 * resources/read, resources/templates/list).
 *
 * Handles three recoverable failure classes, each retrying at most once:
 *   1. Upstream OAuth 401/403 on HTTP/SSE servers: single-flight token refresh
 *      (or reuse of already-rotated DB tokens), stale pool eviction, fresh
 *      session reconnect, and one retry.
 *   2. Disconnect/abort on a connection evicted by a concurrent OAuth refresh:
 *      acquire the fresh session without re-invalidating the pool and retry once.
 *   3. Backend session-lost / transport-lost envelopes: pool invalidation,
 *      fresh session reconnect, and one retry.
 */
export async function requestWithSessionRecovery<T>(
  opts: RequestWithSessionRecoveryOptions<T>,
): Promise<T> {
  try {
    return await opts.attempt(opts.session);
  } catch (error) {
    if (isUpstreamUnauthorizedError(error)) {
      const params = opts.params ?? (await opts.resolveParams?.());
      const isHttpServer =
        params?.type === "SSE" || params?.type === "STREAMABLE_HTTP";

      if (!params || !isHttpServer || !opts.pool.recoverOAuthForServer) {
        throw error;
      }

      const recovery = await opts.pool.recoverOAuthForServer(
        opts.serverUuid,
        params,
        opts.session,
      );

      if (!recovery.recovered || !recovery.oauthTokens) {
        logger.warn(
          `[oauth] runtime ${opts.operation} 401 recovery did not refresh ${opts.serverName} ` +
            `(${opts.serverUuid}): ${recovery.refresh.status}${
              recovery.refresh.error ? ` (${recovery.refresh.error})` : ""
            }`,
        );
        throw error;
      }

      const freshParams: ServerParameters = {
        ...params,
        oauth_tokens: recovery.oauthTokens,
      };

      const fresh = await opts.pool.getSession(
        opts.sessionId,
        opts.serverUuid,
        freshParams,
        opts.namespaceUuid,
        { skipRefreshOn401: true },
      );
      if (!fresh) {
        throw new Error(
          `Failed to re-initialize session for server ${opts.serverUuid} after OAuth token refresh during ${opts.operation}`,
        );
      }

      opts.onFreshSession?.(fresh);
      return await opts.attempt(fresh);
    }

    if (
      opts.session.evictedForOAuthRefresh &&
      isEvictionDisconnectError(error)
    ) {
      const allowEvictionDisconnectRetry =
        opts.retryOnEvictionDisconnect ??
        !opts.operation.startsWith("tools/call");

      if (!allowEvictionDisconnectRetry) {
        logger.info(
          `[oauth] skipping retry after OAuth eviction disconnect for ${opts.operation} on ${opts.serverName} ` +
            `(${opts.serverUuid}) because operation may have side effects`,
        );

        if (opts.onFreshSession) {
          try {
            const params = opts.params ?? (await opts.resolveParams?.());
            if (params) {
              const fresh = await opts.pool.getSession(
                opts.sessionId,
                opts.serverUuid,
                params,
                opts.namespaceUuid,
                { skipRefreshOn401: true },
              );
              if (fresh) {
                opts.onFreshSession(fresh);
              }
            }
          } catch {
            // Best-effort cache repoint only; never replay attempt.
          }
        }

        throw error;
      }

      const params = opts.params ?? (await opts.resolveParams?.());
      if (!params) {
        throw new Error(
          `Cannot re-initialize session: server ${opts.serverUuid} no longer present in namespace ${opts.namespaceUuid ?? "unknown"}`,
        );
      }

      logger.info(
        `[oauth] runtime ${opts.operation} interrupted by OAuth refresh eviction for ${opts.serverName} ` +
          `(${opts.serverUuid}); reconnecting and retrying once`,
      );

      const fresh = await opts.pool.getSession(
        opts.sessionId,
        opts.serverUuid,
        params,
        opts.namespaceUuid,
        { skipRefreshOn401: true },
      );
      if (!fresh) {
        throw new Error(
          `Failed to re-initialize session for server ${opts.serverUuid} after OAuth eviction during ${opts.operation}`,
        );
      }

      opts.onFreshSession?.(fresh);
      return await opts.attempt(fresh);
    }

    if (!isRecoverableBackendError(error)) {
      throw error;
    }

    const params = opts.params ?? (await opts.resolveParams?.());
    if (!params) {
      throw new Error(
        `Cannot re-initialize session: server ${opts.serverUuid} no longer present in namespace ${opts.namespaceUuid ?? "unknown"}`,
      );
    }

    logger.warn(
      `Backend connection lost for server ${opts.serverUuid} (${opts.serverName}) on ${opts.operation}; invalidating pool and retrying once. (envelope: ${
        error instanceof Error ? error.message : String(error)
      })`,
    );

    if (opts.pool.invalidateStaleServerConnection) {
      await opts.pool.invalidateStaleServerConnection(
        opts.sessionId,
        opts.serverUuid,
        opts.session,
      );
    } else {
      await opts.pool.invalidateServerConnection(
        opts.sessionId,
        opts.serverUuid,
      );
    }

    const fresh = await opts.pool.getSession(
      opts.sessionId,
      opts.serverUuid,
      params,
      opts.namespaceUuid,
    );
    if (!fresh) {
      throw new Error(
        `Failed to re-initialize session for server ${opts.serverUuid} after backend session loss during ${opts.operation}`,
      );
    }

    opts.onFreshSession?.(fresh);
    return await opts.attempt(fresh);
  }
}
