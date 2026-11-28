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
  name?: { givenName?: string; familyName?: string; fullName?: string };
  emails?: Array<{ address: string; primary?: boolean; type?: string }>;
  phones?: Array<{ value: string; primary?: boolean }>;
  organizations?: Array<{ name?: string; title?: string; department?: string; primary?: boolean }>;
}

function splitName(first?: string, last?: string, display?: string): [string, string] {
  let fn = (first || "").trim();
  let ln = (last || "").trim();
  if (!fn && display) {
    const parts = display.trim().split(/\s+/);
    fn = parts[0] || "";
    if (parts.length > 1 && !ln) ln = parts.slice(1).join(" ");
  }
  return [fn, ln];
}

function sanitizeCSVCell(v: string): string {
  let s = v.trim();
  while (s.length > 0 && ["=", "+", "-", "@", "\t", "\r"].includes(s[0])) {
    s = s.slice(1).trim();
  }
  return s;
}

export function parseSafeCSV(
  csvText: string,
  opts: { companyDomain?: string; companyName?: string } = {},
): DirectoryRecord[] {
  const lines = csvText.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length < 2) {
    throw new Error("CSV must include a header row and at least one record");
  }
  const splitRow = (line: string): string[] => {
    const out: string[] = [];
    let cur = "";
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuotes && line[i + 1] === '"') {
          cur += '"';
          i++;
        } else {
          inQuotes = !inQuotes;
        }
      } else if (ch === "," && !inQuotes) {
        out.push(cur);
        cur = "";
      } else {
        cur += ch;
      }
    }
    out.push(cur);
    return out;
  };

  const headers = splitRow(lines[0]).map((h) => h.trim().toLowerCase());
  const idx = new Map<string, number>();
  headers.forEach((h, i) => idx.set(h, i));
  if (!idx.has("email") && !idx.has("company_email") && !idx.has("work_email")) {
    throw new Error("CSV header must contain an 'email' column");
  }

  const get = (row: string[], ...keys: string[]): string => {
    for (const k of keys) {
      const i = idx.get(k);
      if (i !== undefined && i < row.length) {
        const val = sanitizeCSVCell(row[i]);
        if (val) return val;
      }
    }
    return "";
  };

  const domain = (opts.companyDomain || "").trim().replace(/^@/, "").toLowerCase();
  const records: DirectoryRecord[] = [];
  for (let r = 1; r < lines.length; r++) {
    const row = splitRow(lines[r]);
    const email = get(row, "email", "company_email", "work_email").toLowerCase();
    if (!email) continue;
    if (domain && !email.endsWith(`@${domain}`)) {
      throw new Error(`Row ${r + 1}: email ${email} does not belong to company domain ${domain}`);
    }
    const alt = get(row, "alternative_email", "personal_email", "recovery_email").toLowerCase();
    const dn = get(row, "display_name", "name", "full_name");
    const [first_name, last_name] = splitName(get(row, "first_name", "firstname"), get(row, "last_name", "lastname"), dn);
    const attrs: Record<string, unknown> = {};
    if (alt && alt !== email) attrs.alternative_email = alt;
    if (dn) attrs.display_name = dn;
    const dept = get(row, "department");
    if (dept) attrs.department = dept;
    const title = get(row, "job_title", "title");
    if (title) attrs.job_title = title;
    const comp = get(row, "company_name", "company", "organization") || opts.companyName;
    if (comp) attrs.company_name = comp;

    records.push({
      external_id: get(row, "external_id", "id") || email,
      username: email,
      email,
      first_name,
      last_name,
      phone: get(row, "phone", "mobile") || undefined,
      status: get(row, "status").toLowerCase() === "disabled" ? "disabled" : "active",
      attributes: attrs,
    });
  }
  return records;
}

export function fromCiveHubDirectory(
  users: CiveHubDirectoryUser[],
  opts: { companyName?: string } = {},
): DirectoryRecord[] {
  return users
    .filter((u) => u.email?.trim())
    .map((u) => {
      const email = u.email.trim().toLowerCase();
      const [first_name, last_name] = splitName(u.first_name, u.last_name, u.display_name);
      const attrs: Record<string, unknown> = {};
      const alt = u.alternative_email?.trim().toLowerCase();
      if (alt && alt !== email) attrs.alternative_email = alt;
      if (u.display_name?.trim()) attrs.display_name = u.display_name.trim();
      if (u.role?.trim()) attrs.source_role = u.role.trim();
      if (u.department?.trim()) attrs.department = u.department.trim();
      if (u.job_title?.trim()) attrs.job_title = u.job_title.trim();
      if (opts.companyName?.trim()) attrs.company_name = opts.companyName.trim();
      return {
        external_id: u.id.trim(),
        username: email,
        email,
        first_name,
        last_name,
        phone: u.phone?.trim() || undefined,
        status: u.suspended ? "disabled" : "active",
        attributes: attrs,
      };
    });
}

export function fromGoogleWorkspaceUsers(
  users: GoogleWorkspaceUser[],
  opts: { companyName?: string } = {},
): DirectoryRecord[] {
  return users
    .filter((u) => u.primaryEmail?.trim())
    .map((u) => {
      const email = u.primaryEmail.trim().toLowerCase();
      const [first_name, last_name] = splitName(u.name?.givenName, u.name?.familyName, u.name?.fullName);
      const attrs: Record<string, unknown> = {};
      const alt =
        u.recoveryEmail?.trim().toLowerCase() ||
        u.emails?.find((e) => !e.primary && e.address && e.address.toLowerCase() !== email)?.address.toLowerCase();
      if (alt && alt !== email) attrs.alternative_email = alt;
      if (u.name?.fullName?.trim()) attrs.display_name = u.name.fullName.trim();
      if (u.orgUnitPath) attrs.org_unit = u.orgUnitPath;
      if (opts.companyName?.trim()) attrs.company_name = opts.companyName.trim();
      const org = u.organizations?.find((o) => o.primary) || u.organizations?.[0];
      if (org?.department) attrs.department = org.department;
      if (org?.title) attrs.job_title = org.title;
      if (org?.name && !attrs.company_name) attrs.company_name = org.name;
      const phone = u.phones?.find((p) => p.primary)?.value || u.phones?.[0]?.value;
      return {
        external_id: u.id.trim(),
        username: email,
        email,
        first_name,
        last_name,
        phone: phone?.trim() || undefined,
        status: u.suspended ? "disabled" : "active",
        attributes: attrs,
      };
    });
}

export class TrustPortDirectoryClient {
  private readonly baseUrl: string;
  private readonly bearerToken: string;
  private readonly tenantId?: string;

  constructor(config: { baseUrl: string; bearerToken: string; tenantId?: string }) {
    this.baseUrl = config.baseUrl.trim().replace(/\/+$/, "");
    if (!this.baseUrl) throw new Error("TrustPortDirectoryClient: baseUrl is required");
    if (!config.bearerToken?.trim()) throw new Error("TrustPortDirectoryClient: bearerToken is required");
    this.bearerToken = config.bearerToken.trim();
    this.tenantId = config.tenantId?.trim() || undefined;
  }

  async previewImport(records: DirectoryRecord[], rules: DirectoryRules): Promise<DirectoryImportResult> {
    return this.request<DirectoryImportResult>("POST", "/api/v1/directory/imports", {
      mode: "preview",
      rules,
      records,
    });
  }

  async applyImport(records: DirectoryRecord[], rules: DirectoryRules, planHash: string): Promise<DirectoryImportResult> {
    if (!planHash?.trim()) throw new Error("planHash is required for applyImport");
    return this.request<DirectoryImportResult>("POST", "/api/v1/directory/imports", {
      mode: "apply",
      rules,
      records,
      plan_hash: planHash,
    });
  }

  async previewAndApplySafe(
    records: DirectoryRecord[],
    rules: DirectoryRules,
    options: { maxDisableRatio?: number } = {},
  ): Promise<DirectoryImportResult> {
    const preview = await this.previewImport(records, rules);
    const maxRatio = options.maxDisableRatio ?? 0.2;
    if (preview.summary.total > 0 && preview.summary.disable / preview.summary.total > maxRatio) {
      throw new Error(
        `Guardrail blocked apply: ${preview.summary.disable}/${preview.summary.total} disables exceeds maxDisableRatio ${maxRatio}`,
      );
    }
    return this.applyImport(records, rules, preview.plan_hash);
  }

  async undoImport(runId: string): Promise<void> {
    await this.request("POST", `/api/v1/directory/imports/${encodeURIComponent(runId)}/undo`);
  }

  private async request<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.bearerToken}`,
      Accept: "application/json",
    };
    if (this.tenantId) headers["X-Tenant-ID"] = this.tenantId;
    if (body !== undefined) headers["Content-Type"] = "application/json";

    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`TrustPort ${method} ${path} failed (${res.status}): ${text}`);
    }
    return (text ? JSON.parse(text) : {}) as T;
  }
}
