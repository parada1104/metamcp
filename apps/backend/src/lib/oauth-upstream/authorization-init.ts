// Server-side OAuth 2.0 authorization initiation for upstream MCP servers.
//
// Runs RFC 9728 Protected Resource Metadata discovery, RFC 8414 / OIDC
// Authorization Server Metadata discovery, RFC 7591 Dynamic Client Registration
// (when no compatible client_information is already persisted), PKCE S256 and
// CSRF state generation, and authorization URL construction on the backend.
//
// Moving initiation server-side avoids browser CORS failures on upstream
// `.well-known/*` and `/register` endpoints (the same rationale as
// `token-exchange.ts`).

import { createHash, randomBytes } from "node:crypto";

import {
  checkResourceAllowed,
  resourceUrlFromServerUrl,
} from "@modelcontextprotocol/sdk/shared/auth-utils.js";
import { LATEST_PROTOCOL_VERSION } from "@modelcontextprotocol/sdk/types.js";
import { OAuthAuthorizationServerBinding } from "@repo/zod-types";

import logger from "../../utils/logger";
import { redactUrlsInText, toLoggableUrl } from "../../utils/redact-url";
import {
  OAuthAuthorizationServerMetadata,
  UpstreamOAuthError,
} from "./token-exchange";

export interface OAuthProtectedResourceMetadata {
  resource?: string;
  authorization_servers?: string[];
  scopes_supported?: string[];
  [key: string]: unknown;
}

export interface DiscoveredOAuthServerInfo {
  authorizationServerUrl: string;
  authorizationServerMetadata: OAuthAuthorizationServerMetadata | null;
  resourceMetadata: OAuthProtectedResourceMetadata | null;
}

export class UpstreamAuthorizationInitError extends Error {
  readonly code: string;
  readonly upstreamStatus?: number;
  readonly oauthError: UpstreamOAuthError | null;

  constructor(args: {
    code: string;
    message: string;
    upstreamStatus?: number;
    oauthError?: UpstreamOAuthError | null;
  }) {
    super(args.message);
    this.name = "UpstreamAuthorizationInitError";
    this.code = args.code;
    this.upstreamStatus = args.upstreamStatus;
    this.oauthError = args.oauthError ?? null;
  }
}

function describeError(error: unknown): string {
  return redactUrlsInText(
    error instanceof Error ? error.message : String(error),
  );
}

export function assertHttpUrl(raw: string, label: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new UpstreamAuthorizationInitError({
      code: "discovery_malformed",
      message: `Invalid ${label} URL returned by upstream server`,
    });
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new UpstreamAuthorizationInitError({
      code: "discovery_malformed",
      message: `Unsupported ${label} protocol "${parsed.protocol}"; expected http: or https:`,
    });
  }
  return parsed;
}

// Compare two issuer identifiers tolerating a single trailing slash
// difference (matching the MCP SDK's issuersMatch helper).
export function issuersMatch(a: string, b: string): boolean {
  let x = a;
  let y = b;
  try {
    x = new URL(a).href;
    y = new URL(b).href;
  } catch {
    // Compare verbatim if either value is not a URL.
  }
  return (
    x === y ||
    (x.endsWith("/") && x.slice(0, -1) === y) ||
    (y.endsWith("/") && y.slice(0, -1) === x)
  );
}

function normalizeResourceMetadataUrl(
  raw: string | null | undefined,
): URL | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  // Reject fragments including a bare trailing "#", which WHATWG URL strips
  // so parsed.hash becomes "".
  if (trimmed.includes("#")) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return null;
  }
  if (parsed.hash !== "") {
    return null;
  }
  return parsed;
}

function splitHeaderRespectingQuotes(value: string): string[] {
  const parts: string[] = [];
  let current = "";
  let inQuotes = false;
  let escaped = false;

  for (const ch of value) {
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && inQuotes) {
      current += ch;
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      current += ch;
      continue;
    }
    if (ch === "," && !inQuotes) {
      parts.push(current);
      current = "";
      continue;
    }
    current += ch;
  }
  parts.push(current);
  return parts;
}

function parseHeaderParamValue(raw: string): string | null {
  if (!raw) return null;
  if (raw.startsWith('"')) {
    let out = "";
    let escaped = false;
    let closedAt = -1;
    for (let i = 1; i < raw.length; i += 1) {
      const ch = raw[i];
      if (escaped) {
        out += ch;
        escaped = false;
        continue;
      }
      if (ch === "\\") {
        escaped = true;
        continue;
      }
      if (ch === '"') {
        closedAt = i;
        break;
      }
      out += ch;
    }
    if (closedAt === -1 || raw.slice(closedAt + 1).trim().length > 0) {
      return null;
    }
    return out;
  }
  if (/[\s"\\]/.test(raw)) {
    return null;
  }
  return raw;
}

// Parse RFC 9728 §5.1 `resource_metadata` parameter from a `WWW-Authenticate`
// header's `Bearer` challenge. Supports quoted and unquoted forms, validates
// http:/https:, rejects fragments (including bare trailing "#"), and returns
// null for malformed/invalid values or non-Bearer challenges.
export function parseResourceMetadataUrlFromAuthenticateHeader(
  headerValue: string | null | undefined,
): string | null {
  if (typeof headerValue !== "string" || !headerValue.trim()) {
    return null;
  }

  const segments = splitHeaderRespectingQuotes(headerValue);
  let inBearerChallenge = false;

  for (const segment of segments) {
    const trimmed = segment.trim();
    if (!trimmed) continue;

    const schemeMatch = /^([!#$%&'*+\-.^_`|~0-9A-Za-z]+)\s+([\s\S]+)$/.exec(
      trimmed,
    );
    let paramsPart = trimmed;
    if (schemeMatch && !schemeMatch[2].startsWith("=")) {
      inBearerChallenge = schemeMatch[1].toLowerCase() === "bearer";
      paramsPart = schemeMatch[2];
    } else if (!trimmed.includes("=")) {
      inBearerChallenge = trimmed.toLowerCase() === "bearer";
      continue;
    }

    if (!inBearerChallenge) continue;

    const eqIndex = paramsPart.indexOf("=");
    if (eqIndex <= 0) continue;

    const paramName = paramsPart.slice(0, eqIndex).trim().toLowerCase();
    if (paramName !== "resource_metadata") continue;

    const rawValue = paramsPart.slice(eqIndex + 1).trim();
    const unquoted = parseHeaderParamValue(rawValue);
    if (unquoted === null) return null;

    const validated = normalizeResourceMetadataUrl(unquoted);
    return validated ? validated.href : null;
  }

  return null;
}

async function fetchJsonObject(
  url: URL,
  fetchImpl: typeof fetch,
  label: string,
): Promise<
  | { kind: "ok"; data: Record<string, unknown> }
  | { kind: "not_ok"; status: number }
  | { kind: "network_error" }
> {
  let response: Response;
  try {
    response = await fetchImpl(url, {
      headers: {
        Accept: "application/json",
        "MCP-Protocol-Version": LATEST_PROTOCOL_VERSION,
      },
    });
  } catch (error) {
    logger.warn(
      `[oauth] ${label} request failed at ${toLoggableUrl(url)}: ${describeError(error)}`,
    );
    return { kind: "network_error" };
  }

  if (!response.ok) {
    if (response.status >= 500) {
      logger.warn(
        `[oauth] ${label} endpoint ${toLoggableUrl(url)} returned HTTP ${response.status}; continuing with remaining candidates`,
      );
    }
    return { kind: "not_ok", status: response.status };
  }

  let data: unknown;
  try {
    data = await response.json();
  } catch (error) {
    throw new UpstreamAuthorizationInitError({
      code: "discovery_malformed",
      upstreamStatus: response.status,
      message: `Upstream ${label} endpoint ${toLoggableUrl(url)} returned 2xx with non-JSON body: ${describeError(error)}`,
    });
  }

  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new UpstreamAuthorizationInitError({
      code: "discovery_malformed",
      upstreamStatus: response.status,
      message: `Upstream ${label} endpoint ${toLoggableUrl(url)} returned 2xx without a JSON object`,
    });
  }

  return { kind: "ok", data: data as Record<string, unknown> };
}

// Tracks why the candidates of one discovery step failed. Only 404 means "this
// document does not exist"; a server error, any other status or an unreachable
// host says nothing about what is published, so it must not be mistaken for
// absence: that would silently select a different authorization server.
class DiscoveryFailures {
  private serverErrorStatus: number | undefined;
  private non404Status: number | undefined;
  private unreachable = false;

  constructor(private readonly label: string) {}

  record(
    result: { kind: "not_ok"; status: number } | { kind: "network_error" },
  ): void {
    if (result.kind === "network_error") {
      this.unreachable = true;
    } else if (result.status !== 404) {
      if (result.status >= 500) this.serverErrorStatus = result.status;
      this.non404Status = result.status;
    }
  }

  throwIfInconclusive(): void {
    const status = this.serverErrorStatus ?? this.non404Status;
    if (status === undefined && !this.unreachable) return;
    throw new UpstreamAuthorizationInitError({
      code: "discovery_failed",
      upstreamStatus: status ?? 0,
      message:
        status !== undefined
          ? `Upstream ${this.label} discovery failed with HTTP ${status}`
          : `Upstream ${this.label} discovery failed: the server could not be reached`,
    });
  }
}

async function discoverProtectedResourceMetadata(
  serverUrl: string,
  fetchImpl: typeof fetch,
  resourceMetadataUrl?: string,
): Promise<OAuthProtectedResourceMetadata | null> {
  const parsed = new URL(serverUrl);
  const candidates: URL[] = [];
  const seen = new Set<string>();
  const pushCandidate = (candidate: URL) => {
    if (!seen.has(candidate.href)) {
      seen.add(candidate.href);
      candidates.push(candidate);
    }
  };

  const hinted = normalizeResourceMetadataUrl(resourceMetadataUrl);
  if (hinted) {
    pushCandidate(hinted);
  }

  if (parsed.pathname !== "/") {
    const cleanPath = parsed.pathname.replace(/\/+$/, "");
    const pathAware = new URL(
      `/.well-known/oauth-protected-resource${cleanPath}`,
      parsed.origin,
    );
    pathAware.search = parsed.search;
    pushCandidate(pathAware);
  }
  pushCandidate(
    new URL("/.well-known/oauth-protected-resource", parsed.origin),
  );

  const failures = new DiscoveryFailures("protected resource metadata");
  for (const candidate of candidates) {
    const result = await fetchJsonObject(
      candidate,
      fetchImpl,
      "protected resource metadata",
    );
    if (result.kind === "ok") {
      return result.data as OAuthProtectedResourceMetadata;
    }
    failures.record(result);
  }
  failures.throwIfInconclusive();

  return null;
}

function buildAuthorizationServerDiscoveryUrls(
  authorizationServerUrl: string,
): URL[] {
  const parsed = new URL(authorizationServerUrl);
  if (parsed.pathname === "/") {
    return [
      new URL("/.well-known/oauth-authorization-server", parsed.origin),
      new URL("/.well-known/openid-configuration", parsed.origin),
    ];
  }

  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  return [
    new URL(
      `/.well-known/oauth-authorization-server${cleanPath}`,
      parsed.origin,
    ),
    new URL(`/.well-known/openid-configuration${cleanPath}`, parsed.origin),
    new URL(`${cleanPath}/.well-known/openid-configuration`, parsed.origin),
  ];
}

export interface DiscoverOAuthServerInfoOptions {
  resourceMetadataUrl?: string;
}

// Discover Protected Resource Metadata (RFC 9728) and Authorization Server
// Metadata (RFC 8414 + OIDC Discovery 1.0) for an upstream MCP server.
export async function discoverOAuthServerInfo(
  serverUrl: string,
  fetchImpl: typeof fetch = fetch,
  options?: DiscoverOAuthServerInfoOptions,
): Promise<DiscoveredOAuthServerInfo> {
  const resourceMetadata = await discoverProtectedResourceMetadata(
    serverUrl,
    fetchImpl,
    options?.resourceMetadataUrl,
  );

  let authorizationServerUrl: string;
  const advertisedAs = resourceMetadata?.authorization_servers?.[0];
  if (typeof advertisedAs === "string" && advertisedAs.trim().length > 0) {
    assertHttpUrl(advertisedAs.trim(), "authorization_servers[0]");
    authorizationServerUrl = advertisedAs.trim();
  } else {
    authorizationServerUrl = new URL("/", serverUrl).href;
  }

  const candidates = buildAuthorizationServerDiscoveryUrls(
    authorizationServerUrl,
  );
  const failures = new DiscoveryFailures("authorization server metadata");

  for (const candidate of candidates) {
    const result = await fetchJsonObject(
      candidate,
      fetchImpl,
      "authorization server metadata",
    );
    if (result.kind === "ok") {
      return {
        authorizationServerUrl,
        authorizationServerMetadata:
          result.data as OAuthAuthorizationServerMetadata,
        resourceMetadata,
      };
    }
    failures.record(result);
  }
  failures.throwIfInconclusive();

  return {
    authorizationServerUrl,
    authorizationServerMetadata: null,
    resourceMetadata,
  };
}

function normalizeScopeList(scopes: unknown): string | undefined {
  if (!Array.isArray(scopes)) return undefined;
  const cleaned = scopes
    .filter((s): s is string => typeof s === "string" && s.trim().length > 0)
    .map((s) => s.trim());
  return cleaned.length > 0 ? cleaned.join(" ") : undefined;
}

async function registerDynamicClient(args: {
  registrationEndpoint: string;
  redirectUri: string;
  scope?: string;
  fetchImpl: typeof fetch;
}): Promise<Record<string, unknown>> {
  const registrationUrl = assertHttpUrl(
    args.registrationEndpoint,
    "registration_endpoint",
  );

  const registrationBody: Record<string, unknown> = {
    redirect_uris: [args.redirectUri],
    token_endpoint_auth_method: "none",
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    client_name: "MetaMCP",
    client_uri: "https://github.com/metatool-ai/metamcp",
  };
  if (args.scope) {
    registrationBody.scope = args.scope;
  }

  let response: Response;
  try {
    response = await args.fetchImpl(registrationUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(registrationBody),
    });
  } catch (error) {
    throw new UpstreamAuthorizationInitError({
      code: "dcr_network_error",
      upstreamStatus: 0,
      message: `Failed to reach dynamic client registration endpoint ${toLoggableUrl(registrationUrl)}: ${describeError(error)}`,
    });
  }

  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }

  if (!response.ok) {
    const oauthError =
      payload &&
      typeof payload === "object" &&
      !Array.isArray(payload) &&
      typeof (payload as { error?: unknown }).error === "string"
        ? (payload as UpstreamOAuthError)
        : null;
    throw new UpstreamAuthorizationInitError({
      code: oauthError?.error ?? "dcr_failed",
      upstreamStatus: response.status,
      oauthError,
      message:
        oauthError?.error_description ??
        oauthError?.error ??
        `Dynamic client registration failed with HTTP ${response.status}`,
    });
  }

  if (
    !payload ||
    typeof payload !== "object" ||
    Array.isArray(payload) ||
    typeof (payload as { client_id?: unknown }).client_id !== "string" ||
    (payload as { client_id: string }).client_id.trim().length === 0
  ) {
    throw new UpstreamAuthorizationInitError({
      code: "dcr_invalid_response",
      upstreamStatus: response.status,
      message:
        "Dynamic client registration returned 2xx without a valid client_id",
    });
  }

  return payload as Record<string, unknown>;
}

export interface InitiateUpstreamOAuthAuthorizationInput {
  serverUrl: string;
  redirectUri: string;
  existingClientInformation: Record<string, unknown> | null | undefined;
  resourceMetadataUrl?: string;
  fetchImpl?: typeof fetch;
}

export interface PersistedOAuthClientInformation {
  client_id: string;
  client_secret?: string;
  client_id_issued_at?: number;
  client_secret_expires_at?: number;
  [key: string]: unknown;
}

export interface InitiateUpstreamOAuthAuthorizationResult {
  authorizationUrl: string;
  clientInformation: PersistedOAuthClientInformation;
  codeVerifier: string;
  expectedState: string;
  issuer: string;
  registeredNewClient: boolean;
  // Persist with the session: the exchange and later refreshes go here.
  authorizationServer: OAuthAuthorizationServerBinding;
}

export function nonEmptyString(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function validateServerCapabilities(
  metadata: OAuthAuthorizationServerMetadata | null,
): void {
  if (!metadata) return;
  if (
    Array.isArray(metadata.response_types_supported) &&
    !metadata.response_types_supported.includes("code")
  ) {
    throw new UpstreamAuthorizationInitError({
      code: "incompatible_auth_server",
      message:
        'Upstream authorization server does not support response_type "code"',
    });
  }
  if (
    Array.isArray(metadata.code_challenge_methods_supported) &&
    !metadata.code_challenge_methods_supported.includes("S256")
  ) {
    throw new UpstreamAuthorizationInitError({
      code: "incompatible_auth_server",
      message:
        'Upstream authorization server does not support PKCE code_challenge_method "S256"',
    });
  }
}

// RFC 8707 resource indicator (MCP spec): only include when PRM is present,
// validate HTTP(S) without fragment (RFC 8707 §2) against the MCP server URL,
// and emit the metadata value verbatim so pathless indicators do not gain a
// trailing slash.
export function resolveResourceIndicator(
  serverUrl: string,
  resourceMetadata: OAuthProtectedResourceMetadata | null,
): string | undefined {
  const configuredResource = nonEmptyString(resourceMetadata?.resource);
  if (!configuredResource) return undefined;

  let allowed = false;
  try {
    const parsedResource = new URL(configuredResource);
    const isHttp =
      parsedResource.protocol === "http:" ||
      parsedResource.protocol === "https:";
    // RFC 8707 §2: resource URIs MUST NOT include a fragment component
    // (including a bare trailing "#", which WHATWG URL normalizes to hash === "").
    if (
      isHttp &&
      parsedResource.hash === "" &&
      !configuredResource.includes("#")
    ) {
      allowed = checkResourceAllowed({
        requestedResource: resourceUrlFromServerUrl(serverUrl),
        configuredResource,
      });
    }
  } catch {
    allowed = false;
  }
  if (!allowed) {
    throw new UpstreamAuthorizationInitError({
      code: "invalid_resource_metadata",
      message: `Protected resource "${redactUrlsInText(configuredResource)}" is invalid or does not match MCP server URL`,
    });
  }
  return configuredResource;
}

// Record the authorization server a flow talks to. The token endpoint is only
// ever one that was configured or published: `<server>/token` is not assumed.
export function buildAuthorizationServerBinding(args: {
  issuer: string;
  tokenEndpoint: string | undefined;
  metadata: OAuthAuthorizationServerMetadata | null;
  resource: string | undefined;
}): OAuthAuthorizationServerBinding {
  if (!args.tokenEndpoint) {
    throw new UpstreamAuthorizationInitError({
      code: "token_endpoint_unknown",
      message:
        "The authorization server does not publish a token endpoint. Set it in the server's advanced OAuth settings.",
    });
  }
  assertHttpUrl(args.tokenEndpoint, "token_endpoint");
  const authMethods = args.metadata?.token_endpoint_auth_methods_supported;
  return {
    issuer: args.issuer,
    token_endpoint: args.tokenEndpoint,
    ...(Array.isArray(authMethods) && {
      token_endpoint_auth_methods_supported: authMethods,
    }),
    ...(args.resource && { resource: args.resource }),
  };
}

async function resolveOrRegisterClient(args: {
  existing: Record<string, unknown> | null;
  effectiveIssuer: string;
  metadata: OAuthAuthorizationServerMetadata | null;
  resourceMetadata: OAuthProtectedResourceMetadata | null;
  redirectUri: string;
  fetchImpl: typeof fetch;
}): Promise<{
  clientInformation: PersistedOAuthClientInformation;
  resolvedScope?: string;
  registeredNewClient: boolean;
}> {
  const existingClientId = nonEmptyString(args.existing?.client_id);
  const existingIssuer = nonEmptyString(args.existing?.issuer);
  const canReuse =
    existingClientId !== undefined &&
    (!existingIssuer || issuersMatch(existingIssuer, args.effectiveIssuer));

  // Scope selection (same order as the MCP SDK): the one the user configured,
  // then the ones the resource publishes, else none, which leaves the choice to
  // the authorization server. Its own `scopes_supported` lists everything it can
  // grant, not what this resource needs. A client with an `issuer` came from
  // dynamic registration, so its `scope` is what the server echoed back rather
  // than something the user chose.
  const resolvedScope =
    (canReuse && !existingIssuer
      ? nonEmptyString(args.existing?.scope)
      : undefined) ??
    normalizeScopeList(args.resourceMetadata?.scopes_supported);

  if (canReuse && args.existing && existingClientId) {
    return {
      clientInformation: {
        ...args.existing,
        client_id: existingClientId,
      },
      resolvedScope,
      registeredNewClient: false,
    };
  }

  const registrationEndpoint = nonEmptyString(
    args.metadata?.registration_endpoint,
  );
  if (!registrationEndpoint) {
    throw new UpstreamAuthorizationInitError({
      code: "dcr_not_supported",
      message:
        "The authorization server does not support Dynamic Client Registration (registration_endpoint missing) and no pre-registered OAuth client is configured.",
    });
  }

  const registered = await registerDynamicClient({
    registrationEndpoint,
    redirectUri: args.redirectUri,
    scope: resolvedScope,
    fetchImpl: args.fetchImpl,
  });

  return {
    clientInformation: {
      ...registered,
      client_id: (registered.client_id as string).trim(),
      issuer: args.effectiveIssuer,
    },
    resolvedScope,
    registeredNewClient: true,
  };
}

function buildAuthorizationUrl(args: {
  authorizationServerUrl: string;
  clientInformation: PersistedOAuthClientInformation;
  metadata: OAuthAuthorizationServerMetadata | null;
  redirectUri: string;
  codeChallenge: string;
  expectedState: string;
  scope?: string;
  resource?: string;
}): string {
  const rawAuthorizationEndpoint =
    nonEmptyString(args.clientInformation.authorization_endpoint) ??
    nonEmptyString(args.metadata?.authorization_endpoint) ??
    new URL("/authorize", args.authorizationServerUrl).toString();

  const authorizationUrl = assertHttpUrl(
    rawAuthorizationEndpoint,
    "authorization_endpoint",
  );

  authorizationUrl.searchParams.set("response_type", "code");
  authorizationUrl.searchParams.set(
    "client_id",
    args.clientInformation.client_id,
  );
  authorizationUrl.searchParams.set("code_challenge", args.codeChallenge);
  authorizationUrl.searchParams.set("code_challenge_method", "S256");
  authorizationUrl.searchParams.set("redirect_uri", args.redirectUri);
  authorizationUrl.searchParams.set("state", args.expectedState);

  if (args.scope) {
    authorizationUrl.searchParams.set("scope", args.scope);
    if (args.scope.split(/\s+/).includes("offline_access")) {
      authorizationUrl.searchParams.set("prompt", "consent");
    }
  }

  if (args.resource) {
    authorizationUrl.searchParams.set("resource", args.resource);
  }

  return authorizationUrl.toString();
}

export async function initiateUpstreamOAuthAuthorization(
  input: InitiateUpstreamOAuthAuthorizationInput,
): Promise<InitiateUpstreamOAuthAuthorizationResult> {
  const fetchImpl = input.fetchImpl ?? fetch;
  assertHttpUrl(input.redirectUri, "redirect_uri");

  const {
    authorizationServerUrl,
    authorizationServerMetadata: metadata,
    resourceMetadata,
  } = await discoverOAuthServerInfo(
    input.serverUrl,
    fetchImpl,
    input.resourceMetadataUrl
      ? { resourceMetadataUrl: input.resourceMetadataUrl }
      : undefined,
  );

  validateServerCapabilities(metadata);

  const effectiveIssuer =
    nonEmptyString(metadata?.issuer) ?? authorizationServerUrl;
  const resource = resolveResourceIndicator(input.serverUrl, resourceMetadata);

  const { clientInformation, resolvedScope, registeredNewClient } =
    await resolveOrRegisterClient({
      existing: input.existingClientInformation ?? null,
      effectiveIssuer,
      metadata,
      resourceMetadata,
      redirectUri: input.redirectUri,
      fetchImpl,
    });

  // RFC 7636 PKCE (S256) and RFC 6749 §10.12 CSRF state nonce (>= 16 bytes).
  const codeVerifier = randomBytes(32).toString("base64url");
  const codeChallenge = createHash("sha256")
    .update(codeVerifier)
    .digest("base64url");
  const expectedState = randomBytes(24).toString("base64url");

  const authorizationUrl = buildAuthorizationUrl({
    authorizationServerUrl,
    clientInformation,
    metadata,
    redirectUri: input.redirectUri,
    codeChallenge,
    expectedState,
    scope: resolvedScope,
    resource,
  });

  const authorizationServer = buildAuthorizationServerBinding({
    issuer: effectiveIssuer,
    tokenEndpoint:
      nonEmptyString(clientInformation.token_endpoint) ??
      nonEmptyString(metadata?.token_endpoint),
    metadata,
    resource,
  });

  return {
    authorizationUrl,
    clientInformation,
    codeVerifier,
    expectedState,
    issuer: effectiveIssuer,
    registeredNewClient,
    authorizationServer,
  };
}
