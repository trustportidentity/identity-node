import { TrustPortIdentityClient, TrustPortConfig, TrustPortClaims, TrustPortUserInfo, TokenResponse } from "./index";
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
export declare function createNextTrustPortAuth(config: NextAuthHandlerConfig): {
    client: TrustPortIdentityClient;
    startLogin(request: Request): Promise<Response>;
    handleCallback(request: Request): Promise<Response>;
    logout(postLogoutRedirectUri?: string, state?: string): Response;
};
