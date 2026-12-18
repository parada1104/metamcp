import { randomUUID } from "node:crypto";

import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import express from "express";

import {
  ApiKeyAuthenticatedRequest,
  authenticateApiKey,
} from "@/middleware/api-key-oauth.middleware";
import { lookupEndpoint } from "@/middleware/lookup-endpoint-middleware";
import { rateLimitMiddleware } from "@/middleware/rate-limit.middleware";
import logger from "@/utils/logger";

import { buildAdminToolsOptions } from "../../lib/admin-mcp/build-admin-tools-options";
import { extractClientHeaders } from "../../lib/metamcp/header-forwarding";
import { MetaMCPHandlerContext } from "../../lib/metamcp/metamcp-middleware/functional-middleware";
import { metaMcpServerPool } from "../../lib/metamcp/metamcp-server-pool";
import { SessionLifetimeManagerImpl } from "../../lib/session-lifetime-manager";

const streamableHttpRouter = express.Router();

// Session lifetime manager for StreamableHTTP sessions
const sessionManager =
  new SessionLifetimeManagerImpl<StreamableHTTPServerTransport>(
    "StreamableHTTP",
  );

const DEFAULT_MAX_STREAMABLE_HTTP_SESSIONS = 100;

function getMaxStreamableHttpSessions(): number {
  const raw = process.env.MAX_STREAMABLE_HTTP_SESSIONS;
  if (raw === undefined || raw.trim() === "") {
    return DEFAULT_MAX_STREAMABLE_HTTP_SESSIONS;
  }
  const parsed = parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 0) {
    return DEFAULT_MAX_STREAMABLE_HTTP_SESSIONS;
  }
  return parsed;
}

function getRequestContext(
  req: ApiKeyAuthenticatedRequest,
): Pick<MetaMCPHandlerContext, "endpointName" | "auth"> {
  return {
    endpointName: req.endpointName,
    auth: {
      method: req.authMethod || "none",
      apiKeyUuid: req.apiKeyUuid,
      apiKeyUserId: req.apiKeyUserId,
      oauthUserId: req.oauthUserId,
    },
  };
}

function normalizeStreamableHttpAcceptHeader(req: express.Request) {
  const acceptHeader = req.headers.accept;
  const acceptsJson =
    typeof acceptHeader === "string" &&
    acceptHeader.includes("application/json");
  const acceptsEventStream =
    typeof acceptHeader === "string" &&
    acceptHeader.includes("text/event-stream");

  // SDK requires both types in Accept to pass validation (returns 406 otherwise).
  if (!acceptsJson || !acceptsEventStream) {
    req.headers.accept = "application/json, text/event-stream";
  }
}

function getSafeHeaders(req: express.Request): Record<string, unknown> {
  const headers = { ...req.headers };
  if (headers.authorization) {
    headers.authorization = "<redacted>";
  }
  if (headers["x-api-key"]) {
    headers["x-api-key"] = "<redacted>";
  }
  return headers;
}

// Cleanup function for a specific session
const cleanupSession = async (
  sessionId: string,
  transport?: StreamableHTTPServerTransport,
) => {
  logger.info(`Cleaning up StreamableHTTP session ${sessionId}`);

  // Use provided transport or get from session manager, and detach immediately
  // so repeated/concurrent cleanups do not double-close.
  const sessionTransport = transport || sessionManager.getSession(sessionId);
  sessionManager.removeSession(sessionId);

  let cleanupError: unknown;

  if (sessionTransport) {
    try {
      logger.info(`Closing transport for session ${sessionId}`);
      await sessionTransport.close();
      logger.info(`Transport cleaned up for session ${sessionId}`);
    } catch (error) {
      cleanupError = error;
      logger.error(`Error closing transport for session ${sessionId}:`, error);
    }
  } else {
    logger.info(`No transport found for session ${sessionId}`);
  }

  // Always clean up MetaMCP server pool session (and its MCP server pool slots),
  // even if transport.close() failed.
  try {
    await metaMcpServerPool.cleanupSession(sessionId);
  } catch (error) {
    cleanupError = cleanupError ?? error;
    logger.error(`Error cleaning up MetaMCP pool session ${sessionId}:`, error);
  }

  if (cleanupError) {
    throw cleanupError;
  }

  logger.info(`Session ${sessionId} cleanup completed successfully`);
};

// Health check endpoint to monitor sessions
streamableHttpRouter.get("/health/sessions", (req, res) => {
  const sessionIds = sessionManager.getSessionIds();
  const poolStatus = metaMcpServerPool.getPoolStatus();
  const mcpServerPoolStatus = metaMcpServerPool.getMcpServerPoolStatus();

  res.json({
    timestamp: new Date().toISOString(),
    streamableHttpSessions: {
      count: sessionIds.length,
      maxSessions: getMaxStreamableHttpSessions(),
      sessionIds: sessionIds,
    },
    metaMcpPoolStatus: poolStatus,
    mcpServerPoolStatus,
    totalActiveSessions: sessionIds.length + poolStatus.active,
  });
});

streamableHttpRouter.get(
  "/:endpoint_name/mcp",
  lookupEndpoint,
  authenticateApiKey,
  rateLimitMiddleware,
  async (req, res) => {
    // const authReq = req as ApiKeyAuthenticatedRequest;
    // const { namespaceUuid, endpointName } = authReq;
    const sessionId = req.headers["mcp-session-id"] as string;

    // logger.info(
    //   `Received GET message for public endpoint ${endpointName} -> namespace ${namespaceUuid} sessionId ${sessionId}`,
    // );

    try {
      logger.info(
        `Looking up existing session: ${sessionId} (active sessions: ${sessionManager.getSessionCount()})`,
      );

      const transport = sessionManager.getSession(sessionId);
      if (!transport) {
        logger.info(`Session ${sessionId} not found in session manager`);
        res.status(404).end("Session not found");
        return;
      } else {
        sessionManager.touchSession(sessionId);
        metaMcpServerPool.touchSession(sessionId);
        logger.info(`Found session ${sessionId}, handling request`);
        normalizeStreamableHttpAcceptHeader(req);
        await transport.handleRequest(req, res);
      }
    } catch (error) {
      logger.error("Error in public endpoint /mcp route:", error);
      res.status(500).json(error);
    }
  },
);

streamableHttpRouter.post(
  "/:endpoint_name/mcp",
  lookupEndpoint,
  authenticateApiKey,
  rateLimitMiddleware,
  async (req, res) => {
    const authReq = req as ApiKeyAuthenticatedRequest;
    const { namespaceUuid, endpointName } = authReq;
    const sessionId = req.headers["mcp-session-id"] as string | undefined;

    // Log authentication information for debugging
    logger.info(`POST /mcp request for endpoint: ${endpointName}`);
    logger.info(`Authentication method: ${authReq.authMethod || "none"}`);
    logger.info(`Session ID: ${sessionId || "new session"}`);
    logger.info("StreamableHTTP request headers:", getSafeHeaders(req));

    res.on("finish", () => {
      logger.info(
        `StreamableHTTP response finished with status ${res.statusCode}`,
      );
      logger.info("StreamableHTTP response headers:", res.getHeaders());
    });

    if (!sessionId) {
      // Generate session ID upfront so errors/uninitialized requests can be cleaned up cleanly
      const newSessionId = randomUUID();
      let transport: StreamableHTTPServerTransport | undefined;
      let sessionInitialized = false;

      try {
        logger.info(
          `New public endpoint StreamableHttp connection request for ${endpointName} -> namespace ${namespaceUuid}`,
        );
        logger.info(
          `Generated new session ID: ${newSessionId} for endpoint: ${endpointName}`,
        );

        // Extract client request headers for per-server header forwarding
        const clientRequestHeaders = extractClientHeaders(req.headers);

        const adminTools = await buildAdminToolsOptions(
          authReq.endpoint,
          authReq,
        );

        // Get or create MetaMCP server instance from the pool
        const mcpServerInstance = await metaMcpServerPool.getServer(
          newSessionId,
          namespaceUuid,
          false,
          clientRequestHeaders,
          adminTools,
          getRequestContext(authReq),
        );
        if (!mcpServerInstance) {
          throw new Error("Failed to get MetaMCP server instance from pool");
        }

        logger.info(
          `Using MetaMCP server instance for public endpoint session ${newSessionId} (endpoint: ${endpointName})`,
        );

        const maxSessions = getMaxStreamableHttpSessions();

        // Create transport with the predetermined session ID.
        // Only register in sessionManager once MCP initialize succeeds so
        // malformed/non-initialize POSTs never leak orphaned sessions.
        transport = new StreamableHTTPServerTransport({
          enableJsonResponse: true,
          sessionIdGenerator: () => newSessionId,
          onsessioninitialized: async (initializedSessionId) => {
            try {
              sessionInitialized = true;
              if (transport) {
                sessionManager.addSession(initializedSessionId, transport);
              }
              logger.info(
                `Session initialized for sessionId: ${initializedSessionId} (endpoint ${endpointName} -> namespace ${namespaceUuid})`,
              );
              logger.info(
                `Total active sessions: ${sessionManager.getSessionCount()}`,
              );

              if (maxSessions > 0) {
                void sessionManager
                  .evictOverflowSessions(
                    maxSessions,
                    async (evictedId, evictedTransport) => {
                      await cleanupSession(evictedId, evictedTransport);
                    },
                    initializedSessionId,
                  )
                  .catch((evictError) => {
                    logger.error(
                      "Error evicting overflow StreamableHTTP sessions:",
                      evictError,
                    );
                  });
              }
            } catch (error) {
              logger.error(
                `Error initializing public endpoint session ${initializedSessionId}:`,
                error,
              );
            }
          },
        });

        // Note: Cleanup is handled via DELETE requests, SESSION_LIFETIME expiry,
        // or LRU eviction when MAX_STREAMABLE_HTTP_SESSIONS is exceeded.
        logger.info("Created public endpoint StreamableHttp transport");

        // Connect the server to the transport before handling the request
        await mcpServerInstance.server.connect(transport);

        // Now handle the request - server is guaranteed to be ready
        normalizeStreamableHttpAcceptHeader(req);
        res.type("application/json");
        await transport.handleRequest(req, res);

        if (!sessionInitialized) {
          logger.info(
            `StreamableHTTP POST without sessionId did not initialize session ${newSessionId}; cleaning up temporary instance`,
          );
          await cleanupSession(newSessionId, transport);
        }
      } catch (error) {
        logger.error("Error in public endpoint /mcp POST route:", error);

        await cleanupSession(newSessionId, transport).catch((cleanupError) => {
          logger.error(
            `Error cleaning up failed StreamableHTTP session ${newSessionId}:`,
            cleanupError,
          );
        });

        // Provide more detailed error information
        const errorMessage =
          error instanceof Error ? error.message : "Unknown error";
        if (!res.headersSent) {
          res.status(500).json({
            error: "Internal server error",
            message: errorMessage,
            endpoint: endpointName,
            timestamp: new Date().toISOString(),
          });
        }
      }
    } else {
      try {
        logger.info(
          `Looking up existing session: ${sessionId} (active sessions: ${sessionManager.getSessionCount()})`,
        );

        const transport = sessionManager.getSession(sessionId);
        if (!transport) {
          logger.error(
            `Transport not found for sessionId ${sessionId} (active sessions: ${sessionManager.getSessionCount()})`,
          );
          res.status(404).json({
            error: "Session not found",
            message: `Transport not found for sessionId ${sessionId}`,
            available_sessions: sessionManager.getSessionIds(),
            timestamp: new Date().toISOString(),
          });
        } else {
          sessionManager.touchSession(sessionId);
          metaMcpServerPool.touchSession(sessionId);
          logger.info(`Found session ${sessionId}, handling request`);
          normalizeStreamableHttpAcceptHeader(req);
          res.type("application/json");
          await transport.handleRequest(req, res);
        }
      } catch (error) {
        logger.error("Error in public endpoint /mcp route:", error);

        const errorMessage =
          error instanceof Error ? error.message : "Unknown error";
        if (!res.headersSent) {
          res.status(500).json({
            error: "Internal server error",
            message: errorMessage,
            session_id: sessionId,
            endpoint: endpointName,
            timestamp: new Date().toISOString(),
          });
        }
      }
    }
  },
);

streamableHttpRouter.delete(
  "/:endpoint_name/mcp",
  lookupEndpoint,
  authenticateApiKey,
  rateLimitMiddleware,
  async (req, res) => {
    const authReq = req as ApiKeyAuthenticatedRequest;
    const { namespaceUuid, endpointName } = authReq;
    const sessionId = req.headers["mcp-session-id"] as string | undefined;

    logger.info(
      `Received DELETE message for public endpoint ${endpointName} -> namespace ${namespaceUuid} sessionId ${sessionId}`,
    );

    if (sessionId) {
      try {
        logger.info(
          `Starting cleanup for session ${sessionId} (active sessions: ${sessionManager.getSessionCount()})`,
        );

        await cleanupSession(sessionId);

        logger.info(
          `Public endpoint session ${sessionId} cleaned up successfully (remaining sessions: ${sessionManager.getSessionCount()})`,
        );

        res.status(200).json({
          message: "Session cleaned up successfully",
          sessionId: sessionId,
          remainingSessions: sessionManager.getSessionIds(),
        });
      } catch (error) {
        logger.error("Error in public endpoint /mcp DELETE route:", error);
        res.status(500).json({
          error: "Cleanup failed",
          message: error instanceof Error ? error.message : "Unknown error",
          sessionId: sessionId,
        });
      }
    } else {
      res.status(400).json({
        error: "Missing sessionId",
        message: "sessionId header is required for cleanup",
      });
    }
  },
);

// Initialize automatic cleanup timer using session manager
sessionManager.startCleanupTimer(async (sessionId, transport) => {
  await cleanupSession(sessionId, transport);
});

export default streamableHttpRouter;
