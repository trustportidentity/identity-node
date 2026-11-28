import {
  TrustPortIdentityClient,
  TrustPortConfig,
  TrustPortClaims,
  TrustPortUserInfo,
  TokenResponse,
  generatePKCE,
  generateState,
  generateNonce,
} from "./index";

export interface NextPKCECookiePayload {
  state: string;
  nonce: string;
  codeVerifier: string;
  next?: string;
}

export interface NextAuthHandlerConfig extends TrustPortConfig {
  cookieName?: string;
  cookieMaxAgeSec?: number;
  onSuccess?: (result: {
    tokens: TokenResponse;
    claims?: TrustPortClaims;
    userInfo: TrustPortUserInfo;
    next?: string;
  }) => Promise<Response> | Response;
}

/**
 * Helper for Next.js App Router Route Handlers (`GET /api/auth/login`, `GET /api/auth/callback`, `GET /api/auth/logout`).
 */
export function createNextTrustPortAuth(config: NextAuthHandlerConfig) {
  const client = new TrustPortIdentityClient(config);
  const cookieName = config.cookieName || "tp_pkce";
  const maxAge = config.cookieMaxAgeSec ?? 600;

  return {
    client,

    async startLogin(request: Request): Promise<Response> {
      const reqUrl = new URL(request.url);
      const next = reqUrl.searchParams.get("next") || "/";
      const pkce = await generatePKCE();
      const state = generateState();
      const nonce = generateNonce();

      const authUrl = client.buildAuthorizationUrl({
        state,
        nonce,
        codeChallenge: pkce.codeChallenge,
      });

      const payload: NextPKCECookiePayload = {
        state,
        nonce,
        codeVerifier: pkce.codeVerifier,
        next,
      };
      const isHttps = reqUrl.protocol === "https:";
      const encoded = encodeURIComponent(JSON.stringify(payload));
      const cookie = `${cookieName}=${encoded}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${isHttps ? "; Secure" : ""}`;

      return new Response(null, {
        status: 302,
        headers: {
          Location: authUrl,
          "Set-Cookie": cookie,
        },
      });
    },

    async handleCallback(request: Request): Promise<Response> {
      const reqUrl = new URL(request.url);
      const cookieHeader = request.headers.get("cookie") || "";
      const rawCookie = cookieHeader
        .split(";")
        .map((c) => c.trim())
        .find((c) => c.startsWith(`${cookieName}=`));

      if (!rawCookie) {
        return Response.json({ error: "missing_pkce_state" }, { status: 400 });
      }

      let pkceState: NextPKCECookiePayload;
      try {
        pkceState = JSON.parse(decodeURIComponent(rawCookie.slice(cookieName.length + 1))) as NextPKCECookiePayload;
      } catch {
        return Response.json({ error: "invalid_pkce_state" }, { status: 400 });
      }

      const code = client.verifyCallbackParams(reqUrl.searchParams, pkceState.state);
      const tokens = await client.exchangeCode({
        code,
        codeVerifier: pkceState.codeVerifier,
      });
      const claims = tokens.id_token
        ? await client.verifyIdToken(tokens.id_token, pkceState.nonce)
        : undefined;
      const userInfo = await client.getUserInfo(tokens.access_token);

      if (config.onSuccess) {
        return config.onSuccess({ tokens, claims, userInfo, next: pkceState.next });
      }

      return Response.json({ tokens, claims, userInfo, next: pkceState.next });
    },

    logout(postLogoutRedirectUri?: string, state?: string): Response {
      const logoutUrl = client.buildLogoutUrl(postLogoutRedirectUri, state);
      return new Response(null, {
        status: 302,
        headers: { Location: logoutUrl },
      });
    },
  };
}
