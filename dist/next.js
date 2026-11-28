"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.createNextTrustPortAuth = createNextTrustPortAuth;
const index_1 = require("./index");
/**
 * Helper for Next.js App Router Route Handlers (`GET /api/auth/login`, `GET /api/auth/callback`, `GET /api/auth/logout`).
 */
function createNextTrustPortAuth(config) {
    const client = new index_1.TrustPortIdentityClient(config);
    const cookieName = config.cookieName || "tp_pkce";
    const maxAge = config.cookieMaxAgeSec ?? 600;
    return {
        client,
        async startLogin(request) {
            const reqUrl = new URL(request.url);
            const next = reqUrl.searchParams.get("next") || "/";
            const pkce = await (0, index_1.generatePKCE)();
            const state = (0, index_1.generateState)();
            const nonce = (0, index_1.generateNonce)();
            const authUrl = client.buildAuthorizationUrl({
                state,
                nonce,
                codeChallenge: pkce.codeChallenge,
            });
            const payload = {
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
        async handleCallback(request) {
            const reqUrl = new URL(request.url);
            const cookieHeader = request.headers.get("cookie") || "";
            const rawCookie = cookieHeader
                .split(";")
                .map((c) => c.trim())
                .find((c) => c.startsWith(`${cookieName}=`));
            if (!rawCookie) {
                return Response.json({ error: "missing_pkce_state" }, { status: 400 });
            }
            let pkceState;
            try {
                pkceState = JSON.parse(decodeURIComponent(rawCookie.slice(cookieName.length + 1)));
            }
            catch {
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
        logout(postLogoutRedirectUri, state) {
            const logoutUrl = client.buildLogoutUrl(postLogoutRedirectUri, state);
            return new Response(null, {
                status: 302,
                headers: { Location: logoutUrl },
            });
        },
    };
}
