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
export declare class TrustPortOAuthError extends Error {
    readonly code: string;
    readonly description?: string | undefined;
    readonly statusCode?: number | undefined;
    constructor(code: string, description?: string | undefined, statusCode?: number | undefined);
}
export declare function generatePKCE(): Promise<PKCEPair>;
export declare function generateState(): string;
export declare function generateNonce(): string;
export declare class TrustPortIdentityClient {
    private readonly issuer;
    private readonly clientId;
    private readonly clientSecret?;
    private readonly redirectUri?;
    private readonly scopes;
    private readonly jwksCacheTtlMs;
    private discoveryCache;
    private jwksKeys;
    private jwksFetchedAt;
    private jwksLastForcedRefresh;
    constructor(config: TrustPortConfig);
    getIssuer(): string;
    discover(): Promise<DiscoveryDocument>;
    buildAuthorizationUrl(opts?: AuthorizeOptions): string;
    verifyCallbackParams(params: URLSearchParams | Record<string, string | undefined>, expectedState?: string): string;
    exchangeCode(params: {
        code: string;
        codeVerifier?: string;
        redirectUri?: string;
    }): Promise<TokenResponse>;
    refreshToken(refreshToken: string): Promise<TokenResponse>;
    private postToken;
    getUserInfo(accessToken: string): Promise<TrustPortUserInfo>;
    revokeToken(token: string, tokenTypeHint?: "access_token" | "refresh_token"): Promise<void>;
    buildLogoutUrl(postLogoutRedirectUri?: string, state?: string): string;
    verifyIdToken(idToken: string, expectedNonce?: string): Promise<TrustPortClaims>;
    verifyAccessToken(accessToken: string): Promise<TrustPortClaims>;
    private verifyJwt;
    private getSigningKey;
}
