import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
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

const sseRouter = express.Router();

// Session lifetime manager for SSE sessions
const sessionManager = new SessionLifetimeManagerImpl<Transport>("SSE");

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

// Cleanup function for a specific session
const cleanupSession = async (sessionId: string, transport?: Transport) => {
  logger.info(`Cleaning up SSE session ${sessionId}`);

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
      logger.error(
        `Error closing SSE transport for session ${sessionId}:`,
        error,
      );
    }
  } else {
    logger.info(`No transport found for session ${sessionId}`);
  }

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

sseRouter.get(
  "/:endpoint_name/sse",
  lookupEndpoint,
  authenticateApiKey,
  rateLimitMiddleware,
  async (req, res) => {
    const authReq = req as ApiKeyAuthenticatedRequest;
    const { namespaceUuid, endpointName } = authReq;

    try {
      logger.info(
        `New public endpoint SSE connection request for ${endpointName} -> namespace ${namespaceUuid}`,
      );

      const webAppTransport = new SSEServerTransport(
        `/metamcp/${endpointName}/message`,
        res,
      );
      logger.info("Created public endpoint SSE transport");

      const sessionId = webAppTransport.sessionId;

      // Extract client request headers for per-server header forwarding
      const clientRequestHeaders = extractClientHeaders(req.headers);

      const adminTools = await buildAdminToolsOptions(
        authReq.endpoint,
        authReq,
      );

      // Get or create MetaMCP server instance from the pool
      const mcpServerInstance = await metaMcpServerPool.getServer(
        sessionId,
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
        `Using MetaMCP server instance for public endpoint session ${sessionId}`,
      );

      sessionManager.addSession(sessionId, webAppTransport);

      // Handle cleanup when connection closes
      res.on("close", async () => {
        logger.info(
          `Public endpoint SSE connection closed for session ${sessionId}`,
        );
        await cleanupSession(sessionId);
      });

      await mcpServerInstance.server.connect(webAppTransport);
    } catch (error) {
      logger.error("Error in public endpoint /sse route:", error);
      res.status(500).json(error);
    }
  },
);

sseRouter.post(
  "/:endpoint_name/message",
  lookupEndpoint,
  authenticateApiKey,
  rateLimitMiddleware,
  async (req, res) => {
    // const authReq = req as ApiKeyAuthenticatedRequest;
    // const { namespaceUuid, endpointName } = authReq;

    try {
      const sessionId = req.query.sessionId;
      // logger.info(
      //   `Received POST message for public endpoint ${endpointName} -> namespace ${namespaceUuid} sessionId ${sessionId}`,
      // );

      const transport = sessionManager.getSession(
        sessionId as string,
      ) as SSEServerTransport;
      if (!transport) {
        res.status(404).end("Session not found");
        return;
      }
      sessionManager.touchSession(sessionId as string);
      metaMcpServerPool.touchSession(sessionId as string);
      await transport.handlePostMessage(req, res);
    } catch (error) {
      logger.error("Error in public endpoint /message route:", error);
      res.status(500).json(error);
    }
  },
);

// Initialize automatic cleanup timer using session manager
sessionManager.startCleanupTimer(async (sessionId, transport) => {
  await cleanupSession(sessionId, transport);
});

export default sseRouter;
