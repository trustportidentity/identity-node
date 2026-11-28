# @trustportidentity/identity-node

Official TrustPort Identity SDK for **Node.js**, **Next.js**, **Express**, **NestJS**, and **Edge** runtimes (Cloudflare Workers, Vercel Edge). Supports OAuth 2.0, OpenID Connect (OIDC), PKCE, JWKS token verification, and directory provisioning.

## Requirements

- Node.js `18+` (uses standard Web `fetch` and `crypto.subtle`)
- A TrustPort Identity application (`clientId`, `redirectUri`, and `clientSecret` for confidential server-side apps)

## Installation

```bash
npm install @trustportidentity/identity-node
```

## Quick Start (Core Client)

```ts
import {
  TrustPortIdentityClient,
  generatePKCE,
  generateState,
  generateNonce,
} from "@trustportidentity/identity-node";

const client = new TrustPortIdentityClient({
  issuer: process.env.TRUSTPORT_ISSUER!, // e.g. "https://id.trustportidentity.com"
  clientId: process.env.TRUSTPORT_CLIENT_ID!,
  clientSecret: process.env.TRUSTPORT_CLIENT_SECRET, // Omit for public PKCE clients
  redirectUri: "https://app.example.com/auth/callback",
});
```

### 1. Redirect User to Sign In

```ts
const pkce = await generatePKCE();
const state = generateState();
const nonce = generateNonce();

// Save state, nonce, and pkce.codeVerifier in an HttpOnly session/cookie
const authUrl = client.buildAuthorizationUrl({
  state,
  nonce,
  codeChallenge: pkce.codeChallenge,
});
```

### 2. Handle Callback & Verify Tokens

```ts
// Verify state and issuer from callback query parameters
const code = client.verifyCallback(url.searchParams, expectedState);

// Exchange authorization code for tokens
const tokens = await client.exchangeCode(code, codeVerifier);

// Verify ID token signature via JWKS and validate nonce
const claims = await client.verifyIdToken(tokens.id_token!, expectedNonce);
console.log(claims.sub, claims.email, claims.roles);
```

### 3. Refresh, UserInfo, Revoke, and Logout

```ts
const refreshed = await client.refreshToken(tokens.refresh_token!);
const profile = await client.getUserInfo(tokens.access_token);
await client.revokeToken(tokens.refresh_token!, "refresh_token");

const logoutUrl = client.buildLogoutUrl("https://app.example.com", state);
```

## Framework Integrations

### Next.js (`@trustportidentity/identity-node/next`)

Creates ready-to-use route handlers for login initiation, callback verification, and sign-out using signed/HttpOnly PKCE cookies:

```ts
import { createNextTrustPortAuth } from "@trustportidentity/identity-node/next";

export const trustport = createNextTrustPortAuth({
  issuer: process.env.TRUSTPORT_ISSUER!,
  clientId: process.env.TRUSTPORT_CLIENT_ID!,
  clientSecret: process.env.TRUSTPORT_CLIENT_SECRET,
  redirectUri: `${process.env.NEXT_PUBLIC_APP_URL}/api/auth/callback`,
});
```

### Express (`@trustportidentity/identity-node/express`)

Protects Express routes by validating `Authorization: Bearer <token>` access tokens and attaching verified claims to `req`:

```ts
import express from "express";
import { trustportAuthMiddleware } from "@trustportidentity/identity-node/express";

const app = express();

const requireAuth = trustportAuthMiddleware({
  issuer: process.env.TRUSTPORT_ISSUER!,
  clientId: process.env.TRUSTPORT_CLIENT_ID!,
});

app.get("/api/me", requireAuth, (req, res) => {
  res.json({ user: (req as any).trustport });
});
```

### NestJS (`@trustportidentity/identity-node/nestjs`)

Use `TrustPortAuthGuard` to protect controllers or routes:

```ts
import { Controller, Get, Req, UseGuards } from "@nestjs/common";
import { TrustPortAuthGuard } from "@trustportidentity/identity-node/nestjs";

@Controller("profile")
export class ProfileController {
  @Get()
  @UseGuards(
    new TrustPortAuthGuard({
      issuer: process.env.TRUSTPORT_ISSUER!,
      clientId: process.env.TRUSTPORT_CLIENT_ID!,
    }),
  )
  getProfile(@Req() req: any) {
    return req.trustport;
  }
}
```

### Edge Runtimes

The package automatically resolves to the Edge-compatible entry (`./dist/edge.js`) under `edge-light`, `workerd`, `worker`, and `browser` export conditions, with zero Node-only dependencies.

## Directory Sync (`@trustportidentity/identity-node/directory`)

Import and normalize users from CSV or external directory exports with preview/apply safety:

```ts
import {
  TrustPortDirectoryClient,
  parseSafeCSV,
  fromCiveHubDirectory,
  fromGoogleWorkspaceUsers,
} from "@trustportidentity/identity-node/directory";

const directory = new TrustPortDirectoryClient({
  baseUrl: process.env.TRUSTPORT_ISSUER!,
  apiKey: process.env.TRUSTPORT_DIRECTORY_API_KEY!,
});
```

## Configuration Reference

| Option | Required | Description |
| :--- | :--- | :--- |
| `issuer` | Yes | Base URL of your TrustPort Identity tenant. |
| `clientId` | Yes | OAuth 2.0 client ID. |
| `clientSecret` | No | Client secret for confidential server-side apps. Omit for public PKCE clients. |
| `redirectUri` | No | Default callback URL registered in TrustPort Identity. |
| `scopes` | No | Defaults to `["openid", "profile", "email"]`. |
| `jwksCacheTtlMs` | No | JWKS cache TTL in milliseconds (default: `3600000` / 1 hour). |

## Security Best Practices

- Never expose `clientSecret` or directory API keys in client-side bundles or public repositories.
- Always use PKCE (`generatePKCE`) and verify `state` and `nonce` on every callback.
- Verify access tokens and ID tokens with `verifyAccessToken` / `verifyIdToken` rather than trusting unverified JWT payloads.
