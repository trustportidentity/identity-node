"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.trustportAuthMiddleware = trustportAuthMiddleware;
const index_1 = require("./index");
/**
 * Express / Connect middleware that verifies `Authorization: Bearer <jwt>` against TrustPort JWKS.
 */
function trustportAuthMiddleware(config) {
    const client = new index_1.TrustPortIdentityClient(config);
    return async function requireTrustPortAuth(req, res, next) {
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
        }
        catch {
            res.setHeader("WWW-Authenticate", 'Bearer error="invalid_token"');
            res.status(401).json({ error: "invalid_token" });
        }
    };
}
