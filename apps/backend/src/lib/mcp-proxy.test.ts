import { SseError } from "@modelcontextprotocol/sdk/client/sse.js";
import { StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { describe, expect, it, vi } from "vitest";

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

const { default: mcpProxy } = await import("./mcp-proxy");

type SentMessage = {
  jsonrpc: string;
  id: unknown;
  error: { code: number; message: string; data: unknown };
};

function fakeTransports(sendError: Error) {
  const sent: SentMessage[] = [];
  const transportToClient = {
    send: vi.fn(async (message: SentMessage) => {
      sent.push(message);
    }),
    close: vi.fn(async () => {}),
  } as unknown as Transport;
  const transportToServer = {
    send: vi.fn(async () => {
      throw sendError;
    }),
    close: vi.fn(async () => {}),
  } as unknown as Transport;
  mcpProxy({ transportToClient, transportToServer });
  return { sent, transportToClient };
}

async function sendThroughProxy(sendError: Error): Promise<SentMessage> {
  const { sent, transportToClient } = fakeTransports(sendError);
  transportToClient.onmessage?.({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-01-01",
      capabilities: {},
      clientInfo: { name: "t", version: "1" },
    },
  } as never);
  // Let the rejected send's catch handler run.
  await vi.waitFor(() => expect(sent).toHaveLength(1));
  return sent[0];
}

describe("mcpProxy upstream send failures", () => {
  it("wraps a StreamableHTTPError 401 with structured data.status 401", async () => {
    const message = await sendThroughProxy(
      new StreamableHTTPError(
        401,
        "Error POSTing to endpoint: token requerido",
      ),
    );

    expect(message.error.code).toBe(-32001);
    expect(message.error.message).toContain("token requerido");
    expect(message.error.data).toMatchObject({ status: 401, code: 401 });
  });

  it("wraps a StreamableHTTPError 500 with data.status 500 (not 401)", async () => {
    const message = await sendThroughProxy(
      new StreamableHTTPError(500, "upstream exploded"),
    );

    expect(message.error.code).toBe(-32001);
    expect(message.error.data).toMatchObject({ status: 500, code: 500 });
  });

  it("wraps an SseError 401 with data.status 401", async () => {
    const message = await sendThroughProxy(
      new SseError(401, "unauthorized", {
        type: "error",
        message: "unauthorized",
      } as never),
    );

    expect(message.error.code).toBe(-32001);
    expect(message.error.data).toMatchObject({ status: 401, code: 401 });
  });

  it("keeps the previous data shape for a generic Error", async () => {
    const boom = new Error("boom");
    const message = await sendThroughProxy(boom);

    expect(message.error.code).toBe(-32001);
    expect(message.error.message).toBe("boom");
    expect(message.error.data).toBe(boom);
  });
});
