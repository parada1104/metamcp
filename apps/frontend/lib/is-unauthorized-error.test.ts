import { SseError } from "@modelcontextprotocol/sdk/client/sse.js";
import { StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";

import { isUnauthorizedError } from "./is-unauthorized-error";

describe("isUnauthorizedError", () => {
  it("matches a wrapped JSON-RPC 401 (McpError -32001 with data.status 401)", () => {
    const error = new McpError(
      ErrorCode.InternalError,
      "Streamable HTTP error: Error POSTing to endpoint: token requerido",
      { status: 401, code: 401 },
    );
    expect(isUnauthorizedError(error)).toBe(true);
  });

  it("matches a wrapped JSON-RPC error with data.code 401", () => {
    const error = new McpError(
      ErrorCode.InternalError,
      "Streamable HTTP error: Error POSTing to endpoint: token requerido",
      { code: 401 },
    );
    expect(isUnauthorizedError(error)).toBe(true);
  });

  it("matches a bare SseError 401", () => {
    expect(
      isUnauthorizedError(
        new SseError(401, "unauthorized", {
          type: "error",
          message: "unauthorized",
        } as never),
      ),
    ).toBe(true);
  });

  it("matches a StreamableHTTPError with code 401", () => {
    expect(isUnauthorizedError(new StreamableHTTPError(401, "x"))).toBe(true);
  });

  it('matches an Error whose message contains "(HTTP 401)"', () => {
    expect(
      isUnauthorizedError(
        new Error("Error POSTing to endpoint (HTTP 401): token requerido"),
      ),
    ).toBe(true);
  });

  it("matches a plain object with status 401", () => {
    expect(isUnauthorizedError({ status: 401 })).toBe(true);
  });

  it("does not match an McpError -32001 without data", () => {
    const error = new McpError(
      ErrorCode.InternalError,
      "Streamable HTTP error: Error POSTing to endpoint: token requerido",
    );
    expect(isUnauthorizedError(error)).toBe(false);
  });

  it("does not match a wrapped JSON-RPC error with data.status 500", () => {
    const error = new McpError(
      ErrorCode.InternalError,
      "Streamable HTTP error: upstream exploded",
      { status: 500, code: 500 },
    );
    expect(isUnauthorizedError(error)).toBe(false);
  });

  it('does not match a generic Error("boom")', () => {
    expect(isUnauthorizedError(new Error("boom"))).toBe(false);
  });
});
