import {
  auth,
  type OAuthClientProvider,
} from "@modelcontextprotocol/sdk/client/auth.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  SSEClientTransport,
  SSEClientTransportOptions,
} from "@modelcontextprotocol/sdk/client/sse.js";
import {
  StreamableHTTPClientTransport,
  StreamableHTTPClientTransportOptions,
} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { RequestOptions } from "@modelcontextprotocol/sdk/shared/protocol.js";
import { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import {
  CancelledNotificationSchema,
  ClientNotification,
  ClientRequest,
  CompleteResultSchema,
  CreateMessageRequestSchema,
  ErrorCode,
  ListRootsRequestSchema,
  LoggingMessageNotificationSchema,
  McpError,
  Progress,
  PromptListChangedNotificationSchema,
  PromptReference,
  ResourceListChangedNotificationSchema,
  ResourceReference,
  ResourceUpdatedNotificationSchema,
  ServerCapabilities,
  ToolListChangedNotificationSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { McpServerType, McpServerTypeEnum } from "@repo/zod-types";
import { useMemoizedFn } from "ahooks";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import type * as z3 from "zod/v3";
import type * as z4 from "zod/v4/core";

import { SESSION_KEYS } from "@/lib/constants";
import { isUnauthorizedError } from "@/lib/is-unauthorized-error";

import { ConnectionStatus } from "../lib/constants";
import { getAppUrl } from "../lib/env";
import {
  Notification,
  StdErrNotificationSchema,
} from "../lib/notificationTypes";
import { clearAuthorized, wasJustAuthorized } from "../lib/oauth-attempt";
import { createAuthProvider } from "../lib/oauth-provider";
import { trpc, vanillaTrpcClient } from "../lib/trpc";

function parseSafeAuthorizationUrl(rawUrl: string): URL | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

interface RecoveryArgs {
  mcpServerUuid: string;
  setConnectionStatus: (status: ConnectionStatus) => void;
  refreshAttempted: boolean;
}

async function refreshStoredToken(mcpServerUuid: string): Promise<boolean> {
  try {
    const result = await vanillaTrpcClient.frontend.oauth.refreshToken.mutate({
      mcp_server_uuid: mcpServerUuid,
    });
    return result.success;
  } catch (refreshError) {
    console.error("Error refreshing OAuth token:", refreshError);
    return false;
  }
}

// Returns true when the caller should reconnect with the refreshed token.
async function recoverFromUnauthorized({
  mcpServerUuid,
  setConnectionStatus,
  refreshAttempted,
}: RecoveryArgs): Promise<boolean> {
  const fail = (message: string) => {
    toast.error(message);
    setConnectionStatus("error");
    return false;
  };

  if (!refreshAttempted && (await refreshStoredToken(mcpServerUuid))) {
    return true;
  }

  if (wasJustAuthorized(mcpServerUuid)) {
    return fail(
      "The MCP server rejected the access token right after authorization. Check the scopes and audience configured for this server, then connect again.",
    );
  }

  try {
    const result =
      await vanillaTrpcClient.frontend.oauth.startAuthorization.mutate({
        mcp_server_uuid: mcpServerUuid,
      });

    if (!result.success) {
      return fail(
        result.error_description ||
          result.error ||
          "Failed to start OAuth authorization",
      );
    }

    const safeUrl = parseSafeAuthorizationUrl(result.authorization_url);
    if (!safeUrl) {
      return fail("Received an invalid OAuth authorization URL.");
    }
    window.location.href = safeUrl.href;
    return false;
  } catch (startError) {
    return fail(
      startError instanceof Error
        ? startError.message
        : "Failed to start OAuth authorization",
    );
  }
}

// Recoveries in progress by server. Connection attempts that fail together
// share one: a second authorization would replace the `state` and the PKCE
// verifier of the first, and a second refresh would spend a rotated token.
const recoveriesInFlight = new Map<string, Promise<boolean>>();

// Handles 401 errors from upstream MCP servers. For persisted MCP servers it
// tries the stored refresh token first and then authorizes, once. Both run
// server-side so upstream OAuth endpoints do not need browser CORS headers.
export async function handleConnectionAuthError({
  error,
  mcpServerUuid,
  url,
  isMetaMCP = false,
  authProvider,
  setConnectionStatus,
  refreshAttempted = false,
}: {
  error: unknown;
  mcpServerUuid: string;
  url: string;
  isMetaMCP?: boolean;
  authProvider: OAuthClientProvider;
  setConnectionStatus: (status: ConnectionStatus) => void;
  refreshAttempted?: boolean;
}): Promise<boolean> {
  if (!isUnauthorizedError(error)) {
    return false;
  }

  sessionStorage.setItem(SESSION_KEYS.SERVER_URL, url || "");
  sessionStorage.setItem(SESSION_KEYS.MCP_SERVER_UUID, mcpServerUuid);

  if (mcpServerUuid && !isMetaMCP) {
    const inFlight = recoveriesInFlight.get(mcpServerUuid);
    if (inFlight) return inFlight;

    const recovery = recoverFromUnauthorized({
      mcpServerUuid,
      setConnectionStatus,
      refreshAttempted,
    }).finally(() => recoveriesInFlight.delete(mcpServerUuid));
    recoveriesInFlight.set(mcpServerUuid, recovery);
    return recovery;
  }

  const result = await auth(authProvider, {
    serverUrl: url || "",
  });
  return result === "AUTHORIZED";
}

// Mirror the MCP SDK's zod 3/4 compatibility types. SDK 1.26 result schemas use
// the zod 4 API (surfaced via zod 3.25's zod/v4 export), so request helpers must
// accept both zod-3-classic and zod-4 schemas exactly like Client.request does.
export type AnySchema = z3.ZodTypeAny | z4.$ZodType;
export type SchemaOutput<S> = S extends z3.ZodTypeAny
  ? z3.infer<S>
  : S extends z4.$ZodType
    ? z4.output<S>
    : never;
export type MakeRequestFn = <T extends AnySchema>(
  request: ClientRequest,
  schema: T,
  options?: RequestOptions & { suppressToast?: boolean },
) => Promise<SchemaOutput<T>>;

interface UseConnectionOptions {
  mcpServerUuid: string;
  transportType: McpServerType;
  url: string;
  bearerToken?: string;
  headerName?: string;
  onNotification?: (notification: Notification) => void;
  onStdErrNotification?: (notification: Notification) => void;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  onPendingRequest?: (request: any, resolve: any, reject: any) => void;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  getRoots?: () => any[];
  isMetaMCP?: boolean;
  includeInactiveServers?: boolean;
  enabled?: boolean; // Skip hook execution when false
}

export function useConnection({
  mcpServerUuid,
  transportType,
  url,
  bearerToken,
  headerName,
  onNotification,
  onStdErrNotification,
  onPendingRequest,
  getRoots,
  isMetaMCP = false,
  includeInactiveServers = false,
  enabled = true,
}: UseConnectionOptions) {
  const authProvider = createAuthProvider(mcpServerUuid, url);
  const [connectionStatus, setConnectionStatus] =
    useState<ConnectionStatus>("disconnected");
  const [serverCapabilities, setServerCapabilities] =
    useState<ServerCapabilities | null>(null);
  const [mcpClient, setMcpClient] = useState<Client | null>(null);
  const [clientTransport, setClientTransport] = useState<Transport | null>(
    null,
  );
  const [requestHistory, setRequestHistory] = useState<
    { request: string; response?: string }[]
  >([]);
  const [completionsSupported, setCompletionsSupported] = useState(true);

  // Fetch timeout configurations from the database
  const { data: mcpTimeout } = trpc.frontend.config.getMcpTimeout.useQuery(
    undefined,
    { enabled: enabled },
  );
  const { data: mcpMaxTotalTimeout } =
    trpc.frontend.config.getMcpMaxTotalTimeout.useQuery(undefined, {
      enabled: enabled,
    });
  const { data: mcpResetTimeoutOnProgress } =
    trpc.frontend.config.getMcpResetTimeoutOnProgress.useQuery(undefined, {
      enabled: enabled,
    });

  const pushHistory = useMemoizedFn((request: object, response?: object) => {
    setRequestHistory((prev) => [
      ...prev,
      {
        request: JSON.stringify(request),
        response: response !== undefined ? JSON.stringify(response) : undefined,
      },
    ]);
  });

  const makeRequest = useMemoizedFn(
    async <T extends AnySchema>(
      request: ClientRequest,
      schema: T,
      options?: RequestOptions & { suppressToast?: boolean },
    ): Promise<SchemaOutput<T>> => {
      if (!mcpClient) {
        throw new Error("MCP client not connected");
      }
      try {
        const abortController = new AbortController();

        // Get configurable timeout values from database, similar to backend metamcp-proxy.ts
        const mcpRequestOptions: RequestOptions = {
          signal: options?.signal ?? abortController.signal,
          resetTimeoutOnProgress:
            options?.resetTimeoutOnProgress ??
            mcpResetTimeoutOnProgress ??
            true,
          timeout: options?.timeout ?? mcpTimeout ?? 60000,
          maxTotalTimeout:
            options?.maxTotalTimeout ?? mcpMaxTotalTimeout ?? 60000,
        };

        // If progress notifications are enabled, add an onprogress hook to the MCP Client request options
        // This is required by SDK to reset the timeout on progress notifications
        if (mcpRequestOptions.resetTimeoutOnProgress) {
          mcpRequestOptions.onprogress = (params: Progress) => {
            // Add progress notification to `Server Notification` window in the UI
            if (onNotification) {
              onNotification({
                method: "notification/progress",
                params,
              });
            }
          };
        }

        let response;
        try {
          response = await mcpClient.request(
            request,
            schema,
            mcpRequestOptions,
          );

          pushHistory(request, response);
        } catch (error) {
          const errorMessage =
            error instanceof Error ? error.message : String(error);
          pushHistory(request, { error: errorMessage });
          throw error;
        }

        return response;
      } catch (e: unknown) {
        if (!options?.suppressToast) {
          const errorString = (e as Error).message ?? String(e);
          toast.error(errorString);
        }
        throw e;
      }
    },
  );

  const handleCompletion = useMemoizedFn(
    async (
      ref: ResourceReference | PromptReference,
      argName: string,
      value: string,
      signal?: AbortSignal,
    ): Promise<string[]> => {
      if (!mcpClient || !completionsSupported) {
        return [];
      }

      const request: ClientRequest = {
        method: "completion/complete",
        params: {
          argument: {
            name: argName,
            value,
          },
          ref,
        },
      };

      try {
        const response = await makeRequest(request, CompleteResultSchema, {
          signal,
          suppressToast: true,
        });
        return response?.completion.values || [];
      } catch (e: unknown) {
        // Disable completions silently if the server doesn't support them.
        // See https://github.com/modelcontextprotocol/specification/discussions/122
        if (e instanceof McpError && e.code === ErrorCode.MethodNotFound) {
          setCompletionsSupported(false);
          return [];
        }

        // Unexpected errors - show toast and rethrow
        toast.error(e instanceof Error ? e.message : String(e));
        throw e;
      }
    },
  );

  const sendNotification = useMemoizedFn(
    async (notification: ClientNotification) => {
      if (!mcpClient) {
        const error = new Error("MCP client not connected");
        toast.error(error.message);
        throw error;
      }

      try {
        await mcpClient.notification(notification);
        // Log successful notifications
        pushHistory(notification);
      } catch (e: unknown) {
        if (e instanceof McpError) {
          // Log MCP protocol errors
          pushHistory(notification, { error: e.message });
        }
        toast.error(e instanceof Error ? e.message : String(e));
        throw e;
      }
    },
  );

  const checkProxyHealth = useMemoizedFn(async () => {
    try {
      const proxyHealthUrl = new URL(`/mcp-proxy/server/health`, getAppUrl());

      // Cookies will be sent automatically by the browser
      const proxyHealthResponse = await fetch(proxyHealthUrl, {
        credentials: "include", // Ensure cookies are sent
      });
      const proxyHealth = await proxyHealthResponse.json();
      if (proxyHealth?.status !== "ok") {
        throw new Error("MCP Proxy Server is not healthy");
      }
    } catch (e) {
      console.error("Couldn't connect to MCP Proxy Server", e);
      throw e;
    }
  });

  const is401Error = useMemoizedFn((error: unknown): boolean =>
    isUnauthorizedError(error),
  );

  const isProxyAuthError = useMemoizedFn((error: unknown): boolean => {
    return (
      error instanceof Error &&
      error.message.includes("Authentication required. Use the session token")
    );
  });

  const handleAuthError = useMemoizedFn(
    async (error: unknown, refreshAttempted: boolean) => {
      return handleConnectionAuthError({
        error,
        mcpServerUuid,
        url,
        isMetaMCP,
        authProvider,
        setConnectionStatus,
        refreshAttempted,
      });
    },
  );

  const connect = useMemoizedFn(
    async (
      // `userInitiated`: the user pressed connect, so a new authorization is
      // allowed even if the last one ended in a rejected token.
      options: { userInitiated?: boolean } = {},
      retryCount: number = 0,
    ): Promise<void> => {
      // Skip connection if hook is disabled
      if (!enabled) {
        console.warn("Cannot connect: useConnection hook is disabled");
        setConnectionStatus("disconnected");
        return;
      }

      if (options.userInitiated) {
        clearAuthorized(mcpServerUuid);
      }

      // For MetaMCP connections, we don't need server data
      if (!isMetaMCP) {
        // Ensure transportType is defined
        if (!transportType) {
          console.error(
            "Cannot connect: Transport type not defined or not fetched",
          );
          setConnectionStatus("error");
          return;
        }
      }

      const client = new Client(
        {
          name: "metamcp-proxy",
          version: "2.0.0",
        },
        {
          capabilities: {
            sampling: {},
            roots: {
              listChanged: true,
            },
          },
        },
      );

      try {
        await checkProxyHealth();
      } catch {
        setConnectionStatus("error-connecting-to-proxy");
        return;
      }

      try {
        // Inject auth manually instead of using SSEClientTransport, because we're
        // proxying through the inspector server first.
        const headers: HeadersInit = {};

        // Use manually provided bearer token if available, otherwise use OAuth tokens
        const token =
          bearerToken || (await authProvider.tokens())?.access_token;
        if (token) {
          const authHeaderName = headerName || "Authorization";

          // Add custom header name as a special request header to let the server know which header to pass through
          if (authHeaderName.toLowerCase() !== "authorization") {
            headers[authHeaderName] = token;
            headers["x-custom-auth-header"] = authHeaderName;
          } else {
            headers[authHeaderName] = `Bearer ${token}`;
          }
        }

        // Create appropriate transport
        let transportOptions:
          StreamableHTTPClientTransportOptions | SSEClientTransportOptions;

        let mcpProxyServerUrl: URL;

        // Handle MetaMCP connections
        if (isMetaMCP) {
          // For MetaMCP, we use SSE connection to the metamcp proxy endpoint
          mcpProxyServerUrl = new URL(url, getAppUrl());
          // Add includeInactiveServers as a query parameter
          if (includeInactiveServers) {
            mcpProxyServerUrl.searchParams.append(
              "includeInactiveServers",
              "true",
            );
          }
          transportOptions = {
            eventSourceInit: {
              fetch: (
                url: string | URL | globalThis.Request,
                init?: RequestInit,
              ) =>
                fetch(url, {
                  ...init,
                  headers,
                  credentials: "include",
                }),
            },
            requestInit: {
              headers,
              credentials: "include",
            },
          };
        } else {
          switch (transportType) {
            case McpServerTypeEnum.enum.STDIO:
              mcpProxyServerUrl = new URL(
                `/mcp-proxy/server/stdio`,
                getAppUrl(),
              );
              transportOptions = {
                authProvider: authProvider,
                eventSourceInit: {
                  fetch: (
                    url: string | URL | globalThis.Request,
                    init?: RequestInit,
                  ) =>
                    fetch(url, {
                      ...init,
                      headers,
                      credentials: "include",
                    }),
                },
                requestInit: {
                  headers,
                  credentials: "include",
                },
                // Use maxTotalTimeout from database for reconnection delay, with fallback to 30s
                reconnectionOptions: {
                  maxReconnectionDelay: mcpMaxTotalTimeout ?? 30000,
                  initialReconnectionDelay: 1000,
                  reconnectionDelayGrowFactor: 1.5,
                  maxRetries: 2,
                },
              };
              break;

            case McpServerTypeEnum.enum.SSE:
              mcpProxyServerUrl = new URL(`/mcp-proxy/server/sse`, getAppUrl());
              transportOptions = {
                eventSourceInit: {
                  fetch: (
                    url: string | URL | globalThis.Request,
                    init?: RequestInit,
                  ) =>
                    fetch(url, {
                      ...init,
                      headers,
                      credentials: "include",
                    }),
                },
                requestInit: {
                  headers,
                  credentials: "include",
                },
                // Use maxTotalTimeout from database for reconnection delay, with fallback to 30s
                reconnectionOptions: {
                  maxReconnectionDelay: mcpMaxTotalTimeout ?? 30000,
                  initialReconnectionDelay: 1000,
                  reconnectionDelayGrowFactor: 1.5,
                  maxRetries: 2,
                },
              };
              break;

            case McpServerTypeEnum.enum.STREAMABLE_HTTP:
              mcpProxyServerUrl = new URL(`/mcp-proxy/server/mcp`, getAppUrl());
              transportOptions = {
                authProvider: authProvider,
                eventSourceInit: {
                  fetch: (
                    url: string | URL | globalThis.Request,
                    init?: RequestInit,
                  ) =>
                    fetch(url, {
                      ...init,
                      headers,
                      credentials: "include",
                    }),
                },
                requestInit: {
                  headers,
                  credentials: "include",
                },
                // Use maxTotalTimeout from database for reconnection delay, with fallback to 30s
                reconnectionOptions: {
                  maxReconnectionDelay: mcpMaxTotalTimeout ?? 30000,
                  initialReconnectionDelay: 1000,
                  reconnectionDelayGrowFactor: 1.5,
                  maxRetries: 2,
                },
              };
              break;

            default:
              console.error(`Unsupported transport type: ${transportType}`);
              setConnectionStatus("error");
              return;
          }

          // The proxy resolves command, args, env and url from the stored
          // server configuration; only the server UUID is sent.
          mcpProxyServerUrl.searchParams.append("mcpServerUuid", mcpServerUuid);
          mcpProxyServerUrl.searchParams.append("transportType", transportType);
        }

        if (onNotification) {
          [
            CancelledNotificationSchema,
            LoggingMessageNotificationSchema,
            ResourceUpdatedNotificationSchema,
            ResourceListChangedNotificationSchema,
            ToolListChangedNotificationSchema,
            PromptListChangedNotificationSchema,
          ].forEach((notificationSchema) => {
            client.setNotificationHandler(notificationSchema, onNotification);
          });

          client.fallbackNotificationHandler = (
            notification: Notification,
          ): Promise<void> => {
            onNotification(notification);
            return Promise.resolve();
          };
        }

        if (onStdErrNotification) {
          client.setNotificationHandler(
            StdErrNotificationSchema,
            onStdErrNotification,
          );
        }

        let capabilities;
        try {
          const transport = isMetaMCP
            ? new SSEClientTransport(mcpProxyServerUrl, transportOptions)
            : transportType === McpServerTypeEnum.enum.STREAMABLE_HTTP
              ? new StreamableHTTPClientTransport(mcpProxyServerUrl, {
                  sessionId: undefined,
                  ...transportOptions,
                })
              : new SSEClientTransport(mcpProxyServerUrl, transportOptions);

          await client.connect(transport as Transport);

          setClientTransport(transport);
          clearAuthorized(mcpServerUuid);

          capabilities = client.getServerCapabilities();
          const initializeRequest = {
            method: "initialize",
          };
          pushHistory(initializeRequest, {
            capabilities,
            serverInfo: client.getServerVersion(),
            instructions: client.getInstructions(),
          });
        } catch (error) {
          console.error(
            `Failed to connect to MCP Server via the MCP Inspector Proxy: ${mcpProxyServerUrl}:`,
            error,
          );

          // Check if it's a proxy auth error
          if (isProxyAuthError(error)) {
            toast.error(
              "Please enter the session token from the proxy server console in the Configuration settings.",
            );
            setConnectionStatus("error");
            return;
          }

          const shouldRetry = await handleAuthError(error, retryCount > 0);
          if (shouldRetry) {
            return connect({}, retryCount + 1);
          }
          if (is401Error(error)) {
            // Don't set error state if we're about to redirect for auth

            return;
          }
          throw error;
        }
        setServerCapabilities(capabilities ?? null);
        setCompletionsSupported(true); // Reset completions support on new connection

        if (onPendingRequest) {
          client.setRequestHandler(CreateMessageRequestSchema, (request) => {
            return new Promise((resolve, reject) => {
              onPendingRequest(request, resolve, reject);
            });
          });
        }

        if (getRoots) {
          client.setRequestHandler(ListRootsRequestSchema, async () => {
            return { roots: getRoots() };
          });
        }

        setMcpClient(client);
        setConnectionStatus("connected");
      } catch (e) {
        console.error(e);
        setConnectionStatus("error");
      }
    },
  );

  const disconnect = useMemoizedFn(async () => {
    try {
      if (
        transportType === McpServerTypeEnum.enum.STREAMABLE_HTTP &&
        clientTransport
      ) {
        await (
          clientTransport as StreamableHTTPClientTransport
        ).terminateSession();
      }
      if (mcpClient) {
        await mcpClient.close();
      }
      if (enabled) {
        // Only clear auth provider if hook is enabled (to avoid clearing when just disabled)
        authProvider.clear();
      }
    } catch (error) {
      console.error("Error during disconnect:", error);
    } finally {
      setMcpClient(null);
      setClientTransport(null);
      setConnectionStatus("disconnected");
      setCompletionsSupported(false);
      setServerCapabilities(null);
    }
  });

  // Handle enabled/disabled state changes
  useEffect(() => {
    if (!enabled && connectionStatus === "connected") {
      // Disconnect when hook becomes disabled
      disconnect();
    }
  }, [enabled, connectionStatus, disconnect]);

  // Cleanup handlers for component unmount and browser navigation
  useEffect(() => {
    const handleBeforeUnload = () => {
      // Attempt to close connection gracefully before page unload
      if (connectionStatus === "connected") {
        disconnect();
      }
    };

    const handleUnload = () => {
      // Final cleanup on actual page unload (refresh, close, navigate away)
      if (connectionStatus === "connected") {
        disconnect();
      }
    };

    // Add event listeners for browser navigation
    window.addEventListener("beforeunload", handleBeforeUnload);
    window.addEventListener("unload", handleUnload);

    // Cleanup on component unmount
    return () => {
      window.removeEventListener("beforeunload", handleBeforeUnload);
      window.removeEventListener("unload", handleUnload);
      if (connectionStatus === "connected") {
        disconnect();
      }
    };
  }, [connectionStatus, disconnect]);

  return {
    connectionStatus,
    serverCapabilities,
    mcpClient,
    requestHistory,
    makeRequest,
    sendNotification,
    handleCompletion,
    completionsSupported,
    connect,
    disconnect,
  };
}
