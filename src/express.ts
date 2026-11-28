import { TrustPortIdentityClient, TrustPortClaims, TrustPortConfig } from "./index";

export interface ExpressLikeRequest {
  headers: Record<string, string | string[] | undefined>;
  trustportClaims?: TrustPortClaims;
}

export interface ExpressLikeResponse {
  status(code: number): ExpressLikeResponse;
  json(body: unknown): void;
  setHeader(name: string, value: string): void;
}

export type ExpressNextFunction = (err?: unknown) => void;

/**
 * Express / Connect middleware that verifies `Authorization: Bearer <jwt>` against TrustPort JWKS.
 */
export function trustportAuthMiddleware(config: TrustPortConfig) {
  const client = new TrustPortIdentityClient(config);

  return async function requireTrustPortAuth(
    req: ExpressLikeRequest,
    res: ExpressLikeResponse,
    next: ExpressNextFunction,
  ): Promise<void> {
    const raw = req.headers.authorization || req.headers.Authorization;
    const header = Array.isArray(raw) ? raw[0] : raw;
    if (!header || !header.toLowerCase().startsWith("bearer ")) {
      res.setHeader("WWW-Authenticate", 'Bearer error="invalid_request"');
      res.status(401).json({ error: "unauthorized" });
      return;
    }

    try {
      const token = header.slice(7).trim();
      req.trustportClaims = await client.verifyAccessToken(token);
      next();
    } catch {
      res.setHeader("WWW-Authenticate", 'Bearer error="invalid_token"');
      res.status(401).json({ error: "invalid_token" });
    }
  };
}
