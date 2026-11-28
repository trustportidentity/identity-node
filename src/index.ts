export interface TrustPortConfig {
  /** Base issuer URL of TrustPort Identity (e.g. "https://auth.trustportidentity.com"). */
  issuer: string;
  /** Registered OAuth2 client ID. */
  clientId: string;
  /** Optional for public PKCE clients; required for confidential clients. */
  clientSecret?: string;
  /** Default OAuth2 redirect_uri. */
  redirectUri?: string;
  /** Scopes requested during authorization. Defaults to ["openid", "profile", "email"]. */
  scopes?: string[];
  /** JWKS cache TTL in milliseconds. Defaults to 3600000 (1 hour). */
  jwksCacheTtlMs?: number;
}

export interface DiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint: string;
  jwks_uri: string;
  revocation_endpoint?: string;
  introspection_endpoint?: string;
  end_session_endpoint?: string;
}

export interface PKCEPair {
  codeVerifier: string;
  codeChallenge: string;
  method: "S256";
}

export interface AuthorizeOptions {
  redirectUri?: string;
  scopes?: string[];
  state?: string;
  nonce?: string;
  codeChallenge?: string;
  prompt?: "none" | "login" | "consent" | "select_account";
  loginHint?: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token?: string;
  id_token?: string;
  scope?: string;
}

export interface TrustPortClaims {
  sub: string;
  iss: string;
  aud?: string | string[];
  tid?: string;
  sid?: string;
  jti?: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  given_name?: string;
  family_name?: string;
  picture?: string;
  roles?: string[];
  scope?: string;
  nonce?: string;
  auth_time?: number;
  iat?: number;
  exp?: number;
  nbf?: number;
  [key: string]: unknown;
}

export interface TrustPortUserInfo {
  sub: string;
  tid?: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  given_name?: string;
  family_name?: string;
  picture?: string;
  roles?: string[];
}

export class TrustPortOAuthError extends Error {
  constructor(
    public readonly code: string,
    public readonly description?: string,
    public readonly statusCode?: number,
  ) {
    super(description ? `TrustPort OAuth error (${code}): ${description}` : `TrustPort OAuth error: ${code}`);
    this.name = "TrustPortOAuthError";
  }
}

interface JWK {
  kty: string;
  kid?: string;
  use?: string;
  alg?: string;
  n?: string;
  e?: string;
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function randomBase64Url(numBytes: number): string {
  const bytes = new Uint8Array(numBytes);
  globalThis.crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

export async function generatePKCE(): Promise<PKCEPair> {
  const codeVerifier = randomBase64Url(48);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(codeVerifier));
  return {
    codeVerifier,
    codeChallenge: toBase64Url(new Uint8Array(digest)),
    method: "S256",
  };
}

export function generateState(): string {
  return randomBase64Url(32);
}

export function generateNonce(): string {
  return randomBase64Url(32);
}

export class TrustPortIdentityClient {
  private readonly issuer: string;
  private readonly clientId: string;
  private readonly clientSecret?: string;
  private readonly redirectUri?: string;
  private readonly scopes: string[];
  private readonly jwksCacheTtlMs: number;

  private discoveryCache: DiscoveryDocument | null = null;
  private jwksKeys = new Map<string, CryptoKey>();
  private jwksFetchedAt = 0;
  private jwksLastForcedRefresh = 0;

  constructor(config: TrustPortConfig) {
    this.issuer = config.issuer.trim().replace(/\/+$/, "");
    if (!this.issuer) throw new Error("TrustPortIdentityClient: issuer is required");
    this.clientId = config.clientId;
    this.clientSecret = config.clientSecret;
    this.redirectUri = config.redirectUri;
    this.scopes = config.scopes?.length ? config.scopes : ["openid", "profile", "email"];
    this.jwksCacheTtlMs = config.jwksCacheTtlMs ?? 3_600_000;
  }

  getIssuer(): string {
    return this.issuer;
  }

  async discover(): Promise<DiscoveryDocument> {
    if (this.discoveryCache) return this.discoveryCache;
    const res = await fetch(`${this.issuer}/.well-known/openid-configuration`, {
      headers: { Accept: "application/json" },
    });
    if (!res.ok) {
      throw new Error(`OpenID discovery failed with status ${res.status}`);
    }
    const doc = (await res.json()) as Partial<DiscoveryDocument>;
    this.discoveryCache = {
      issuer: (doc.issuer || this.issuer).replace(/\/+$/, ""),
      authorization_endpoint: doc.authorization_endpoint || `${this.issuer}/oauth/authorize`,
      token_endpoint: doc.token_endpoint || `${this.issuer}/oauth/token`,
      userinfo_endpoint: doc.userinfo_endpoint || `${this.issuer}/oidc/userinfo`,
      jwks_uri: doc.jwks_uri || `${this.issuer}/.well-known/jwks.json`,
      revocation_endpoint: doc.revocation_endpoint || `${this.issuer}/oauth/revoke`,
      introspection_endpoint: doc.introspection_endpoint,
      end_session_endpoint: doc.end_session_endpoint || `${this.issuer}/oidc/logout`,
    };
    return this.discoveryCache;
  }

  buildAuthorizationUrl(opts: AuthorizeOptions = {}): string {
    const redirectUri = opts.redirectUri || this.redirectUri;
    if (!this.clientId) throw new Error("TrustPortIdentityClient: clientId is required");
    if (!redirectUri) throw new Error("TrustPortIdentityClient: redirectUri is required");

    const authEndpoint = this.discoveryCache?.authorization_endpoint || `${this.issuer}/oauth/authorize`;
    const url = new URL(authEndpoint);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", this.clientId);
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("scope", (opts.scopes?.length ? opts.scopes : this.scopes).join(" "));
    if (opts.state) url.searchParams.set("state", opts.state);
    if (opts.nonce) url.searchParams.set("nonce", opts.nonce);
    if (opts.codeChallenge) {
      url.searchParams.set("code_challenge", opts.codeChallenge);
      url.searchParams.set("code_challenge_method", "S256");
    }
    if (opts.prompt) url.searchParams.set("prompt", opts.prompt);
    if (opts.loginHint) url.searchParams.set("login_hint", opts.loginHint);
    return url.toString();
  }

  verifyCallbackParams(params: URLSearchParams | Record<string, string | undefined>, expectedState?: string): string {
    const get = (k: string) => (params instanceof URLSearchParams ? params.get(k) ?? undefined : params[k]);
    const err = get("error");
    if (err) {
      throw new TrustPortOAuthError(err, get("error_description"));
    }
    if (expectedState && get("state") !== expectedState) {
      throw new Error("OAuth state mismatch");
    }
    const iss = get("iss")?.replace(/\/+$/, "");
    if (iss && iss !== this.issuer) {
      throw new Error(`OAuth issuer mix-up detected: got ${iss}, expected ${this.issuer}`);
    }
    const code = get("code");
    if (!code) {
      throw new Error("Missing authorization code in callback");
    }
    return code;
  }

  async exchangeCode(params: {
    code: string;
    codeVerifier?: string;
    redirectUri?: string;
  }): Promise<TokenResponse> {
    const redirectUri = params.redirectUri || this.redirectUri;
    const form = new URLSearchParams();
    form.set("grant_type", "authorization_code");
    form.set("code", params.code);
    if (redirectUri) form.set("redirect_uri", redirectUri);
    if (params.codeVerifier) form.set("code_verifier", params.codeVerifier);
    return this.postToken(form);
  }

  async refreshToken(refreshToken: string): Promise<TokenResponse> {
    const form = new URLSearchParams();
    form.set("grant_type", "refresh_token");
    form.set("refresh_token", refreshToken);
    return this.postToken(form);
  }

  private async postToken(form: URLSearchParams): Promise<TokenResponse> {
    const disc = await this.discover();
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    };
    if (this.clientId && this.clientSecret) {
      headers.Authorization = `Basic ${btoa(`${this.clientId}:${this.clientSecret}`)}`;
    } else if (this.clientId) {
      form.set("client_id", this.clientId);
    }

    const res = await fetch(disc.token_endpoint, {
      method: "POST",
      headers,
      body: form.toString(),
    });
    const text = await res.text();
    const data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
    if (!res.ok) {
      if (typeof data.error === "string") {
        throw new TrustPortOAuthError(data.error, data.error_description as string | undefined, res.status);
      }
      throw new Error(`Token endpoint returned status ${res.status}`);
    }
    return data as unknown as TokenResponse;
  }

  async getUserInfo(accessToken: string): Promise<TrustPortUserInfo> {
    const disc = await this.discover();
    const res = await fetch(disc.userinfo_endpoint, {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: "application/json",
      },
    });
    if (!res.ok) {
      throw new Error(`UserInfo request failed with status ${res.status}`);
    }
    return (await res.json()) as TrustPortUserInfo;
  }

  async revokeToken(token: string, tokenTypeHint?: "access_token" | "refresh_token"): Promise<void> {
    const disc = await this.discover();
    const form = new URLSearchParams();
    form.set("token", token);
    if (tokenTypeHint) form.set("token_type_hint", tokenTypeHint);
    const res = await fetch(disc.revocation_endpoint || `${this.issuer}/oauth/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString(),
    });
    if (!res.ok) {
      throw new Error(`Token revocation failed with status ${res.status}`);
    }
  }

  buildLogoutUrl(postLogoutRedirectUri?: string, state?: string): string {
    const endpoint = this.discoveryCache?.end_session_endpoint || `${this.issuer}/oidc/logout`;
    const url = new URL(endpoint);
    if (postLogoutRedirectUri) url.searchParams.set("post_logout_redirect_uri", postLogoutRedirectUri);
    if (state) url.searchParams.set("state", state);
    return url.toString();
  }

  async verifyIdToken(idToken: string, expectedNonce?: string): Promise<TrustPortClaims> {
    const claims = await this.verifyJwt(idToken);
    const aud = Array.isArray(claims.aud) ? claims.aud : claims.aud ? [claims.aud] : [];
    if (this.clientId && !aud.includes(this.clientId)) {
      throw new Error(`Token audience mismatch: expected ${this.clientId}`);
    }
    if (expectedNonce && claims.nonce !== expectedNonce) {
      throw new Error("Token nonce mismatch");
    }
    return claims;
  }

  async verifyAccessToken(accessToken: string): Promise<TrustPortClaims> {
    return this.verifyJwt(accessToken);
  }

  private async verifyJwt(rawToken: string): Promise<TrustPortClaims> {
    const parts = rawToken.trim().split(".");
    if (parts.length !== 3) throw new Error("Malformed JWT");
    const [headB64, payloadB64, sigB64] = parts;
    const header = JSON.parse(new TextDecoder().decode(fromBase64Url(headB64))) as { alg?: string; kid?: string };
    if (header.alg !== "RS256") {
      throw new Error(`Unsupported JWT algorithm: ${header.alg ?? "unknown"}`);
    }

    const disc = await this.discover();
    const key = await this.getSigningKey(disc.jwks_uri, header.kid || "");
    const data = new TextEncoder().encode(`${headB64}.${payloadB64}`);
    const sig = fromBase64Url(sigB64);
    const sigBuf = sig.buffer.slice(sig.byteOffset, sig.byteOffset + sig.byteLength) as ArrayBuffer;
    const valid = await globalThis.crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sigBuf, data);
    if (!valid) throw new Error("Invalid JWT signature");

    const claims = JSON.parse(new TextDecoder().decode(fromBase64Url(payloadB64))) as TrustPortClaims;
    const now = Math.floor(Date.now() / 1000);
    const skew = 30;
    if (claims.exp && now - skew > claims.exp) throw new Error("Token expired");
    if (claims.nbf && now + skew < claims.nbf) throw new Error("Token not yet valid");

    const expectedIss = disc.issuer.replace(/\/+$/, "");
    const actualIss = (claims.iss || "").replace(/\/+$/, "");
    if (expectedIss && actualIss !== expectedIss) {
      throw new Error(`Issuer mismatch: got ${claims.iss}, expected ${disc.issuer}`);
    }
    return claims;
  }

  private async getSigningKey(jwksUri: string, kid: string): Promise<CryptoKey> {
    const fresh = Date.now() - this.jwksFetchedAt < this.jwksCacheTtlMs;
    const cached = this.jwksKeys.get(kid);
    if (cached && fresh) return cached;

    const force = !cached;
    if (!force || Date.now() - this.jwksLastForcedRefresh >= 10_000 || this.jwksKeys.size === 0) {
      const res = await fetch(jwksUri, { headers: { Accept: "application/json" } });
      if (!res.ok) {
        if (cached) return cached;
        throw new Error(`JWKS fetch failed with status ${res.status}`);
      }
      const doc = (await res.json()) as { keys?: JWK[] };
      const next = new Map<string, CryptoKey>();
      for (const jwk of doc.keys || []) {
        if (jwk.kty !== "RSA" || !jwk.n || !jwk.e || !jwk.kid) continue;
        const imported = await globalThis.crypto.subtle.importKey(
          "jwk",
          { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
          { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
          false,
          ["verify"],
        );
        next.set(jwk.kid, imported);
      }
      this.jwksKeys = next;
      this.jwksFetchedAt = Date.now();
      this.jwksLastForcedRefresh = this.jwksFetchedAt;
    }

    const resolved = this.jwksKeys.get(kid);
    if (!resolved) throw new Error(`JWKS signing key not found for kid=${kid}`);
    return resolved;
  }
}
