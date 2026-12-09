import { SseError } from "@modelcontextprotocol/sdk/client/sse.js";
import { StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

/**
 * True when an error means the upstream MCP server answered 401 and the UI
 * should start the OAuth flow. Covers the bare error and the same 401 wrapped
 * by the MCP proxy as a JSON-RPC error (-32001) whose `data` carries the HTTP
 * status (`{ status: 401 }` / legacy `{ code: 401 }`).
 */
export function isUnauthorizedError(error: unknown): boolean {
  if (!error || typeof error !== "object") {
    return false;
  }

  const record = error as Record<string, unknown>;

  // Wrapped JSON-RPC error (McpError -32001): HTTP status lives in `data`.
  const data = record.data;
  if (data && typeof data === "object") {
    const d = data as Record<string, unknown>;
    if (d.status === 401 || d.code === 401) {
      return true;
    }
  }

  if (
    (error instanceof SseError && error.code === 401) ||
    (error instanceof StreamableHTTPError && error.code === 401) ||
    // StreamableHTTPError-like errors (SDK `.code` is the HTTP status).
    (error instanceof Error && record.code === 401) ||
    (error instanceof Error && error.message.includes("401")) ||
    (error instanceof Error && error.message.includes("Unauthorized")) ||
    (error instanceof TypeError && error.message.includes("401")) ||
    record.status === 401
  ) {
    return true;
  }

  return false;
}
