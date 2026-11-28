import { TrustPortConfig } from "./index";
export interface NestExecutionContext {
    switchToHttp(): {
        getRequest<T = Record<string, unknown>>(): T;
    };
}
/**
 * Framework-agnostic NestJS CanActivate-compatible guard for TrustPort Bearer JWTs.
 */
export declare class TrustPortAuthGuard {
    private readonly client;
    constructor(config: TrustPortConfig);
    canActivate(context: NestExecutionContext): Promise<boolean>;
}
