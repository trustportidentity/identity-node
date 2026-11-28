import { TrustPortIdentityClient, TrustPortClaims, TrustPortConfig } from "./index";

export interface NestExecutionContext {
  switchToHttp(): {
    getRequest<T = Record<string, unknown>>(): T;
  };
}

/**
 * Framework-agnostic NestJS CanActivate-compatible guard for TrustPort Bearer JWTs.
 */
export class TrustPortAuthGuard {
  private readonly client: TrustPortIdentityClient;

  constructor(config: TrustPortConfig) {
    this.client = new TrustPortIdentityClient(config);
  }

  async canActivate(context: NestExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<{
      headers?: Record<string, string | undefined>;
      user?: TrustPortClaims;
    }>();
    const auth = req.headers?.authorization || req.headers?.Authorization;
    if (!auth || !auth.toLowerCase().startsWith("bearer ")) {
      return false;
    }
    try {
      req.user = await this.client.verifyAccessToken(auth.slice(7).trim());
      return true;
    } catch {
      return false;
    }
  }
}
