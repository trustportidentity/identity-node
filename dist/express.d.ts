import { TrustPortClaims, TrustPortConfig } from "./index";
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
export declare function trustportAuthMiddleware(config: TrustPortConfig): (req: ExpressLikeRequest, res: ExpressLikeResponse, next: ExpressNextFunction) => Promise<void>;
