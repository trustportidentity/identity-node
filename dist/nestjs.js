"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.TrustPortAuthGuard = void 0;
const index_1 = require("./index");
/**
 * Framework-agnostic NestJS CanActivate-compatible guard for TrustPort Bearer JWTs.
 */
class TrustPortAuthGuard {
    client;
    constructor(config) {
        this.client = new index_1.TrustPortIdentityClient(config);
    }
    async canActivate(context) {
        const req = context.switchToHttp().getRequest();
        const auth = req.headers?.authorization || req.headers?.Authorization;
        if (!auth || !auth.toLowerCase().startsWith("bearer ")) {
            return false;
        }
        try {
            req.user = await this.client.verifyAccessToken(auth.slice(7).trim());
            return true;
        }
        catch {
            return false;
        }
    }
}
exports.TrustPortAuthGuard = TrustPortAuthGuard;
