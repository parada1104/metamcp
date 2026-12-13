import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { SESSION_KEYS } from "@/lib/constants";

const mockAuth = vi.fn();
const mockStartAuthorizationMutate = vi.fn();
const mockToastError = vi.fn();

vi.mock("@modelcontextprotocol/sdk/client/auth.js", () => ({
  auth: (...args: unknown[]) => mockAuth(...args),
}));

vi.mock("sonner", () => ({
  toast: {
    error: (...args: unknown[]) => mockToastError(...args),
  },
}));

vi.mock("../lib/trpc", () => ({
  trpc: {},
  vanillaTrpcClient: {
    frontend: {
      oauth: {
        startAuthorization: {
          mutate: (...args: unknown[]) => mockStartAuthorizationMutate(...args),
        },
      },
    },
  },
}));

describe("handleConnectionAuthError", () => {
  const SERVER_UUID = "00000000-0000-0000-0000-000000000123";
  const SERVER_URL = "https://mcp.upstream.example/mcp";

  let storage: Map<string, string>;
  let fakeWindow: { location: { href: string } };
  const originalWindow = globalThis.window;
  const originalSessionStorage = globalThis.sessionStorage;

  beforeEach(() => {
    vi.clearAllMocks();
    storage = new Map<string, string>();
    fakeWindow = {
      location: { href: "https://metamcp.example.com/mcp-servers" },
    };

    Object.defineProperty(globalThis, "sessionStorage", {
      value: {
        getItem: (key: string) => storage.get(key) ?? null,
        setItem: (key: string, value: string) => {
          storage.set(key, value);
        },
        removeItem: (key: string) => {
          storage.delete(key);
        },
      },
      configurable: true,
    });

    Object.defineProperty(globalThis, "window", {
      value: fakeWindow,
      configurable: true,
    });
  });

  afterEach(() => {
    if (originalWindow === undefined) {
      Reflect.deleteProperty(globalThis, "window");
    } else {
      Object.defineProperty(globalThis, "window", {
        value: originalWindow,
        configurable: true,
      });
    }

    if (originalSessionStorage === undefined) {
      Reflect.deleteProperty(globalThis, "sessionStorage");
    } else {
      Object.defineProperty(globalThis, "sessionStorage", {
        value: originalSessionStorage,
        configurable: true,
      });
    }
  });

  const dummyAuthProvider = {} as never;

  it("handles a wrapped JSON-RPC 401 via backend startAuthorization and redirects", async () => {
    const { handleConnectionAuthError } = await import("./useConnection");

    const wrapped401 = new McpError(
      ErrorCode.InternalError,
      "Streamable HTTP error: Error POSTing to endpoint: unauthorized",
      { status: 401, code: 401 },
    );

    mockStartAuthorizationMutate.mockResolvedValue({
      success: true,
      authorization_url:
        "https://auth.upstream.example/authorize?response_type=code&state=abc",
    });

    const setConnectionStatus = vi.fn();

    const shouldRetry = await handleConnectionAuthError({
      error: wrapped401,
      mcpServerUuid: SERVER_UUID,
      url: SERVER_URL,
      authProvider: dummyAuthProvider,
      setConnectionStatus,
    });

    expect(shouldRetry).toBe(false);
    expect(storage.get(SESSION_KEYS.SERVER_URL)).toBe(SERVER_URL);
    expect(storage.get(SESSION_KEYS.MCP_SERVER_UUID)).toBe(SERVER_UUID);
    expect(mockStartAuthorizationMutate).toHaveBeenCalledWith({
      mcp_server_uuid: SERVER_UUID,
    });
    expect(mockAuth).not.toHaveBeenCalled();
    expect(fakeWindow.location.href).toBe(
      "https://auth.upstream.example/authorize?response_type=code&state=abc",
    );
    expect(mockToastError).not.toHaveBeenCalled();
    expect(setConnectionStatus).not.toHaveBeenCalled();
  });

  it("shows toast error and marks connectionStatus as error when startAuthorization returns failure", async () => {
    const { handleConnectionAuthError } = await import("./useConnection");

    const wrapped401 = new McpError(
      ErrorCode.InternalError,
      "Streamable HTTP error: unauthorized",
      { status: 401, code: 401 },
    );

    mockStartAuthorizationMutate.mockResolvedValue({
      success: false,
      error: "dcr_not_supported",
      error_description:
        "The authorization server does not support Dynamic Client Registration.",
    });

    const setConnectionStatus = vi.fn();
    const initialHref = fakeWindow.location.href;

    const shouldRetry = await handleConnectionAuthError({
      error: wrapped401,
      mcpServerUuid: SERVER_UUID,
      url: SERVER_URL,
      authProvider: dummyAuthProvider,
      setConnectionStatus,
    });

    expect(shouldRetry).toBe(false);
    expect(fakeWindow.location.href).toBe(initialHref);
    expect(mockToastError).toHaveBeenCalledWith(
      "The authorization server does not support Dynamic Client Registration.",
    );
    expect(setConnectionStatus).toHaveBeenCalledWith("error");
  });

  it("shows toast error and marks connectionStatus as error when startAuthorization throws", async () => {
    const { handleConnectionAuthError } = await import("./useConnection");

    const wrapped401 = new McpError(
      ErrorCode.InternalError,
      "Streamable HTTP error: unauthorized",
      { status: 401, code: 401 },
    );

    mockStartAuthorizationMutate.mockRejectedValue(
      new Error("Network failure"),
    );

    const setConnectionStatus = vi.fn();
    const initialHref = fakeWindow.location.href;

    const shouldRetry = await handleConnectionAuthError({
      error: wrapped401,
      mcpServerUuid: SERVER_UUID,
      url: SERVER_URL,
      authProvider: dummyAuthProvider,
      setConnectionStatus,
    });

    expect(shouldRetry).toBe(false);
    expect(fakeWindow.location.href).toBe(initialHref);
    expect(mockToastError).toHaveBeenCalledWith("Network failure");
    expect(setConnectionStatus).toHaveBeenCalledWith("error");
  });

  it("rejects non-HTTP(S) authorization_url from startAuthorization without redirecting", async () => {
    const { handleConnectionAuthError } = await import("./useConnection");

    const wrapped401 = new McpError(
      ErrorCode.InternalError,
      "Streamable HTTP error: unauthorized",
      { status: 401, code: 401 },
    );

    mockStartAuthorizationMutate.mockResolvedValue({
      success: true,
      authorization_url: "javascript:alert(1)",
    });

    const setConnectionStatus = vi.fn();
    const initialHref = fakeWindow.location.href;

    const shouldRetry = await handleConnectionAuthError({
      error: wrapped401,
      mcpServerUuid: SERVER_UUID,
      url: SERVER_URL,
      authProvider: dummyAuthProvider,
      setConnectionStatus,
    });

    expect(shouldRetry).toBe(false);
    expect(fakeWindow.location.href).toBe(initialHref);
    expect(mockToastError).toHaveBeenCalledWith(
      "Received an invalid OAuth authorization URL.",
    );
    expect(setConnectionStatus).toHaveBeenCalledWith("error");
  });

  it("ignores non-401 errors without touching sessionStorage or calling startAuthorization", async () => {
    const { handleConnectionAuthError } = await import("./useConnection");

    const non401 = new McpError(
      ErrorCode.InternalError,
      "Streamable HTTP error: upstream exploded",
      { status: 500, code: 500 },
    );

    const setConnectionStatus = vi.fn();

    const shouldRetry = await handleConnectionAuthError({
      error: non401,
      mcpServerUuid: SERVER_UUID,
      url: SERVER_URL,
      authProvider: dummyAuthProvider,
      setConnectionStatus,
    });

    expect(shouldRetry).toBe(false);
    expect(storage.size).toBe(0);
    expect(mockStartAuthorizationMutate).not.toHaveBeenCalled();
    expect(mockAuth).not.toHaveBeenCalled();
    expect(mockToastError).not.toHaveBeenCalled();
    expect(setConnectionStatus).not.toHaveBeenCalled();
  });
});
