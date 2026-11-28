export interface DirectoryRecord {
    external_id: string;
    username: string;
    email: string;
    first_name: string;
    last_name: string;
    phone?: string;
    status?: "active" | "disabled";
    password_hash?: string;
    attributes?: Record<string, unknown>;
}
export interface DirectoryRules {
    source: string;
    precedence?: string[];
    email_domain?: string;
    legacy_domains?: string[];
    rewrite_all_domains?: boolean;
    mark_email_verified?: boolean;
    import_passwords?: boolean;
    full_feed?: boolean;
    disable_leavers?: boolean;
}
export interface DirectorySummary {
    total: number;
    create: number;
    update: number;
    link: number;
    unchanged: number;
    disable: number;
    review: number;
    skip: number;
}
export interface DirectoryImportResult {
    run_id: string;
    applied: boolean;
    summary: DirectorySummary;
    plan_hash: string;
    items: Array<{
        index: number;
        external_id: string;
        email?: string;
        username?: string;
        action: string;
        user_id?: string;
        matched_by?: string;
        reason?: string;
    }>;
    items_truncated?: boolean;
}
export interface CiveHubDirectoryUser {
    id: string;
    email: string;
    alternative_email?: string;
    display_name?: string;
    first_name?: string;
    last_name?: string;
    role?: string;
    department?: string;
    job_title?: string;
    phone?: string;
    suspended?: boolean;
}
export interface GoogleWorkspaceUser {
    id: string;
    primaryEmail: string;
    recoveryEmail?: string;
    suspended?: boolean;
    orgUnitPath?: string;
    name?: {
        givenName?: string;
        familyName?: string;
        fullName?: string;
    };
    emails?: Array<{
        address: string;
        primary?: boolean;
        type?: string;
    }>;
    phones?: Array<{
        value: string;
        primary?: boolean;
    }>;
    organizations?: Array<{
        name?: string;
        title?: string;
        department?: string;
        primary?: boolean;
    }>;
}
export declare function parseSafeCSV(csvText: string, opts?: {
    companyDomain?: string;
    companyName?: string;
}): DirectoryRecord[];
export declare function fromCiveHubDirectory(users: CiveHubDirectoryUser[], opts?: {
    companyName?: string;
}): DirectoryRecord[];
export declare function fromGoogleWorkspaceUsers(users: GoogleWorkspaceUser[], opts?: {
    companyName?: string;
}): DirectoryRecord[];
export declare class TrustPortDirectoryClient {
    private readonly baseUrl;
    private readonly bearerToken;
    private readonly tenantId?;
    constructor(config: {
        baseUrl: string;
        bearerToken: string;
        tenantId?: string;
    });
    previewImport(records: DirectoryRecord[], rules: DirectoryRules): Promise<DirectoryImportResult>;
    applyImport(records: DirectoryRecord[], rules: DirectoryRules, planHash: string): Promise<DirectoryImportResult>;
    previewAndApplySafe(records: DirectoryRecord[], rules: DirectoryRules, options?: {
        maxDisableRatio?: number;
    }): Promise<DirectoryImportResult>;
    undoImport(runId: string): Promise<void>;
    private request;
}
