// Decides where a token request (code exchange or refresh) is sent.
//
// These requests carry the authorization code, the PKCE verifier, the refresh
// token and the client secret, so the destination is never assumed. In order:
//
//   1. `client_information.token_endpoint`, configured by the user.
//   2. The authorization server recorded when the flow started.
//   3. For sessions without that record (created by an older version, or
//      started by the browser): discovery, and only if it is conclusive.
//
// Anything else is an error. The caller keeps the session untouched, so a
// transient failure is retried later and a permanent one asks the user to
// authorize again.

import { OAuthAuthorizationServerBinding } from "@repo/zod-types";

import {
  assertHttpUrl,
  buildAuthorizationServerBinding,
  discoverOAuthServerInfo,
  issuersMatch,
  nonEmptyString,
  resolveResourceIndicator,
  UpstreamAuthorizationInitError,
} from "./authorization-init";
import {
  resolveTokenEndpointAuthMethod,
  TokenEndpointAuthMethod,
} from "./token-exchange";

export interface TokenRequestTarget {
  tokenEndpoint: string;
  authMethod: TokenEndpointAuthMethod;
  resource?: string;
  // Set when discovery was needed. Persist it with the new tokens so the next
  // request no longer depends on discovery.
  discovered?: OAuthAuthorizationServerBinding;
}

async function discoverBinding(
  serverUrl: string,
  clientInformation: Record<string, unknown> | null,
  fetchImpl?: typeof fetch,
): Promise<OAuthAuthorizationServerBinding> {
  const info = await discoverOAuthServerInfo(serverUrl, fetchImpl);
  const metadata = info.authorizationServerMetadata;
  const issuer =
    nonEmptyString(metadata?.issuer) ?? info.authorizationServerUrl;

  // A client from dynamic registration belongs to the server that issued it;
  // its secret and tokens must not travel to another one.
  const clientIssuer = nonEmptyString(clientInformation?.issuer);
  if (clientIssuer && !issuersMatch(clientIssuer, issuer)) {
    throw new UpstreamAuthorizationInitError({
      code: "issuer_mismatch",
      message:
        "The MCP server now points to a different authorization server than the one that issued this OAuth client. Authorize again.",
    });
  }

  return buildAuthorizationServerBinding({
    issuer,
    tokenEndpoint: nonEmptyString(metadata?.token_endpoint),
    metadata,
    resource: resolveResourceIndicator(serverUrl, info.resourceMetadata),
  });
}

export async function resolveTokenRequestTarget(args: {
  serverUrl: string;
  clientInformation: Record<string, unknown> | null;
  binding: OAuthAuthorizationServerBinding | null | undefined;
  fetchImpl?: typeof fetch;
}): Promise<TokenRequestTarget> {
  const configuredEndpoint = nonEmptyString(
    args.clientInformation?.token_endpoint,
  );

  let discovered: OAuthAuthorizationServerBinding | undefined;
  if (!configuredEndpoint && !args.binding) {
    discovered = await discoverBinding(
      args.serverUrl,
      args.clientInformation,
      args.fetchImpl,
    );
  }

  const server = args.binding ?? discovered;
  const tokenEndpoint = configuredEndpoint ?? server?.token_endpoint;
  if (!tokenEndpoint) {
    // Unreachable: discovery either yields an endpoint or throws.
    throw new Error("No token endpoint resolved");
  }
  assertHttpUrl(tokenEndpoint, "token_endpoint");

  return {
    tokenEndpoint,
    authMethod: resolveTokenEndpointAuthMethod({
      clientInformation: args.clientInformation,
      discovered: server ?? null,
      hasSecret: Boolean(nonEmptyString(args.clientInformation?.client_secret)),
    }),
    ...(server?.resource && { resource: server.resource }),
    ...(discovered && { discovered }),
  };
}
