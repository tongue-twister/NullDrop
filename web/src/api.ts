// Typed relay HTTP client with retry/backoff and exact error UX mapping.
// Every URL passes through buildApiUrl() so fragments can never be emitted.

import { buildApiUrl } from "./url";

export interface ApiErrorBody {
  code: string;
  message: string;
  expected_index?: number;
}

export interface ApiEnvelope<T> {
  data: T | null;
  error: ApiErrorBody | null;
  meta: Record<string, never>;
}

export class RelayHttpError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly retryAfterSecs: number | null;
  public readonly expectedIndex: number | null;
  public readonly expiresAt: string | null;
  public readonly retried: boolean;

  constructor(
    status: number,
    code: string,
    message: string,
    retryAfterSecs: number | null = null,
    expectedIndex: number | null = null,
    expiresAt: string | null = null,
    retried = false
  ) {
    super(message);
    this.status = status;
    this.code = code;
    this.retryAfterSecs = retryAfterSecs;
    this.expectedIndex = expectedIndex;
    this.expiresAt = expiresAt;
    this.retried = retried;
  }
}

export interface PowChallengeData {
  nonce: string;
  difficulty: number;
  expires_at: string;
  max_drop_bytes?: number;
}

export interface GetChunkResult {
  bytes: Uint8Array;
  expiresAtMs: number | null;
}

export function parseDropExpiresAtHeader(value: string | null): number | null {
  if (!value) return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

export interface Capabilities {
  require_license: boolean;
  free_max_ttl_secs: number;
  licensed_max_ttl_secs: number;
  max_drop_bytes: number;
  max_total_bytes: number;
  max_batch_chunks: number;
  admin_enabled?: boolean;
  admin_auth_required?: boolean;
}

export const DEFAULT_CAPABILITIES: Capabilities = {
  require_license: false,
  free_max_ttl_secs: 172_800,
  licensed_max_ttl_secs: 172_800,
  max_drop_bytes: 0,
  max_total_bytes: 0,
  max_batch_chunks: 0,
  admin_enabled: false,
  admin_auth_required: false,
};

export interface AdminLicenseConfig {
  configured: boolean;
  require_license: boolean;
  licensed_max_ttl_secs: number;
  pubkey: string | null;
}

export interface AdminStatusData {
  uptime_secs: number;
  port: number;
  license_config: AdminLicenseConfig;
  drops: {
    total: number;
    ready: number;
    claimed: number;
    uploading: number;
  };
  storage: {
    used_bytes: number;
    max_bytes: number;
  };
  build: {
    version: string;
  };
}

export interface AdminKeygenData {
  pubkey: string;
}

export interface AdminIssueRequest {
  tier: string;
  max_ttl_secs: number;
  max_drop_bytes: number;
  valid_days: number;
  max_uses: number;
}

export interface AdminIssueData {
  blob: string;
  payload: Record<string, unknown>;
}

export interface AdminConfigRequest {
  require_license?: boolean;
  licensed_max_ttl_secs?: number;
}

export interface AdminConfigData {
  require_license: boolean;
  licensed_max_ttl_secs: number;
}

export interface AdminDropItem {
  db_key: string;
  state: string;
  chunk_count: number;
  total_bytes: number;
  expires_at: string;
  claimed_at: string | null;
}

export interface AdminDropsData {
  drops: AdminDropItem[];
}

export interface CreateDropData {
  drop_id: string;
  upload_url: string;
  expires_at?: string;
  max_batch_chunks?: number;
  licensed?: boolean;
  tier?: string;
}

export interface PutChunkData {
  index: number;
  bytes: number;
  finalized: boolean;
  expires_at?: string;
}

export interface BatchPutData {
  start: number;
  count: number;
  bytes: number;
  finalized: boolean;
  expires_at?: string;
}

export interface ClaimDropData {
  download_url: string;
  expires_at: string;
  chunk_count: number;
  total_ciphertext_bytes: number;
  max_batch_chunks?: number;
}

export interface DeleteDropData {
  deleted: boolean;
}

export type RetryStatusCallback = (message: string) => void;

async function sleepMs(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return;
  await new Promise<void>((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException("Aborted", "AbortError"));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException("Aborted", "AbortError"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function parseRetryAfter(resp: Response): number | null {
  const raw = resp.headers.get("Retry-After");
  if (!raw) return null;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
}

async function parseErrorResponse(
  resp: Response,
  retried = false
): Promise<RelayHttpError> {
  const retryAfter = parseRetryAfter(resp);
  const expiresAt = resp.headers.get("X-Drop-Expires-At");
  try {
    const json = (await resp.json()) as ApiEnvelope<unknown>;
    if (json && json.error) {
      return new RelayHttpError(
        resp.status,
        json.error.code,
        json.error.message,
        retryAfter,
        typeof json.error.expected_index === "number"
          ? json.error.expected_index
          : null,
        expiresAt,
        retried
      );
    }
  } catch {
    // Non-JSON error body
  }
  return new RelayHttpError(
    resp.status,
    resp.status >= 500 ? "INTERNAL_ERROR" : "BAD_REQUEST",
    `HTTP ${resp.status}`,
    retryAfter,
    null,
    expiresAt,
    retried
  );
}

function isRetryableStatus(status: number): boolean {
  return status === 429 || status >= 500;
}

async function fetchWithRetry(
  url: string,
  init: RequestInit,
  opts: {
    maxRetries?: number;
    deadlineMs?: number;
    onStatus?: RetryStatusCallback;
    signal?: AbortSignal;
  } = {}
): Promise<Response> {
  const maxRetries = opts.maxRetries ?? 3;
  let attempt = 0;

  while (true) {
    if (opts.signal?.aborted) {
      throw new DOMException("Aborted", "AbortError");
    }
    try {
      const resp = await fetch(url, {
        ...init,
        credentials: "omit",
        referrerPolicy: "no-referrer",
        cache: "no-store",
        signal: opts.signal,
      });

      if (resp.ok) {
        return resp;
      }

      const err = await parseErrorResponse(resp, attempt > 0);
      if (!isRetryableStatus(resp.status) || attempt >= maxRetries) {
        throw err;
      }

      const waitSecs = err.retryAfterSecs ?? Math.pow(2, attempt);
      if (opts.deadlineMs !== undefined && Date.now() + waitSecs * 1000 >= opts.deadlineMs) {
        throw err;
      }

      attempt++;
      if (resp.status === 429) {
        for (let s = waitSecs; s > 0; s--) {
          opts.onStatus?.(`Rate limited. Retrying in ${s}s...`);
          await sleepMs(1000, opts.signal);
        }
      } else {
        opts.onStatus?.(`Transient relay error (${resp.status}). Retrying...`);
        await sleepMs(waitSecs * 1000, opts.signal);
      }
    } catch (err) {
      if (err instanceof RelayHttpError) {
        throw err;
      }
      if (err instanceof DOMException && err.name === "AbortError") {
        throw err;
      }
      if (attempt >= maxRetries) {
        throw new RelayHttpError(0, "NETWORK_ERROR", "Network error.");
      }
      const waitMs = Math.pow(2, attempt) * 500;
      if (opts.deadlineMs !== undefined && Date.now() + waitMs >= opts.deadlineMs) {
        throw new RelayHttpError(0, "NETWORK_ERROR", "Network error.");
      }
      attempt++;
      opts.onStatus?.("Network error. Retrying...");
      await sleepMs(waitMs, opts.signal);
    }
  }
}

export class RelayClient {
  private readonly origin: string;

  constructor(origin: string) {
    this.origin = origin;
  }

  public async getCapabilities(): Promise<Capabilities> {
    const url = buildApiUrl(this.origin, "/v1/capabilities");
    try {
      const resp = await fetch(url, {
        method: "GET",
        credentials: "omit",
        referrerPolicy: "no-referrer",
        cache: "no-store",
      });
      if (!resp.ok) {
        return { ...DEFAULT_CAPABILITIES };
      }
      const env = (await resp.json()) as ApiEnvelope<Capabilities>;
      if (!env.data) {
        return { ...DEFAULT_CAPABILITIES };
      }
      return env.data;
    } catch {
      return { ...DEFAULT_CAPABILITIES };
    }
  }

  public async requestPowChallenge(
    onStatus?: RetryStatusCallback,
    signal?: AbortSignal
  ): Promise<PowChallengeData> {
    const url = buildApiUrl(this.origin, "/v1/pow/challenge");
    const resp = await fetchWithRetry(url, { method: "POST" }, { onStatus, signal });
    const env = (await resp.json()) as ApiEnvelope<PowChallengeData>;
    if (!env.data) {
      throw new RelayHttpError(resp.status, "INTERNAL_ERROR", "Missing challenge data");
    }
    return env.data;
  }

  public async createDrop(
    nonce: string,
    counter: number,
    onStatus?: RetryStatusCallback,
    signal?: AbortSignal,
    opts?: { ttlSecs?: number; license?: string }
  ): Promise<CreateDropData> {
    const url = buildApiUrl(this.origin, "/v1/drops");
    const payload: {
      pow: { nonce: string; counter: number };
      ttl_secs?: number;
      license?: string;
    } = { pow: { nonce, counter } };
    if (opts?.ttlSecs !== undefined) {
      payload.ttl_secs = opts.ttlSecs;
    }
    if (opts?.license) {
      payload.license = opts.license;
    }
    const resp = await fetchWithRetry(
      url,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      },
      { onStatus, signal }
    );
    const env = (await resp.json()) as ApiEnvelope<CreateDropData>;
    if (!env.data) {
      throw new RelayHttpError(resp.status, "INTERNAL_ERROR", "Missing drop data");
    }
    return env.data;
  }

  public async putChunk(
    dropId: string,
    index: number,
    chunkBytes: Uint8Array,
    isFinal: boolean,
    onStatus?: RetryStatusCallback,
    signal?: AbortSignal
  ): Promise<PutChunkData> {
    const suffix = isFinal ? "?final=true" : "";
    const url = buildApiUrl(
      this.origin,
      `/v1/drops/${encodeURIComponent(dropId)}/chunks/${index}${suffix}`
    );
    const body = new Uint8Array(chunkBytes);
    const resp = await fetchWithRetry(
      url,
      {
        method: "PUT",
        headers: { "Content-Type": "application/octet-stream" },
        body,
      },
      { onStatus, signal }
    );
    const headerExpiresAt = resp.headers.get("X-Drop-Expires-At");
    const env = (await resp.json()) as ApiEnvelope<PutChunkData>;
    if (!env.data) {
      throw new RelayHttpError(resp.status, "INTERNAL_ERROR", "Missing chunk response");
    }
    if (headerExpiresAt) {
      env.data.expires_at = headerExpiresAt;
    }
    return env.data;
  }

  public async batchPutChunks(
    dropId: string,
    start: number,
    count: number,
    batchBytes: Uint8Array,
    isFinal: boolean,
    onStatus?: RetryStatusCallback,
    signal?: AbortSignal
  ): Promise<BatchPutData> {
    const finalParam = isFinal ? "&final=true" : "";
    const url = buildApiUrl(
      this.origin,
      `/v1/drops/${encodeURIComponent(dropId)}/chunks?start=${start}&count=${count}${finalParam}`
    );
    const body = new Uint8Array(batchBytes);
    const resp = await fetchWithRetry(
      url,
      {
        method: "PUT",
        headers: { "Content-Type": "application/octet-stream" },
        body,
      },
      { onStatus, signal }
    );
    const headerExpiresAt = resp.headers.get("X-Drop-Expires-At");
    const env = (await resp.json()) as ApiEnvelope<BatchPutData>;
    if (!env.data) {
      throw new RelayHttpError(
        resp.status,
        "INTERNAL_ERROR",
        "Missing batch chunk response"
      );
    }
    if (headerExpiresAt) {
      env.data.expires_at = headerExpiresAt;
    }
    return env.data;
  }

  public async claimDrop(
    dropId: string,
    onStatus?: RetryStatusCallback
  ): Promise<ClaimDropData> {
    const url = buildApiUrl(
      this.origin,
      `/v1/drops/${encodeURIComponent(dropId)}/claim`
    );
    const resp = await fetchWithRetry(url, { method: "POST" }, { onStatus });
    const env = (await resp.json()) as ApiEnvelope<ClaimDropData>;
    if (!env.data) {
      throw new RelayHttpError(resp.status, "INTERNAL_ERROR", "Missing claim data");
    }
    return env.data;
  }

  public async getChunk(
    dropId: string,
    index: number,
    deadlineMs: number,
    onStatus?: RetryStatusCallback
  ): Promise<GetChunkResult> {
    const url = buildApiUrl(
      this.origin,
      `/v1/drops/${encodeURIComponent(dropId)}/chunks/${index}`
    );
    const resp = await fetchWithRetry(
      url,
      { method: "GET" },
      { maxRetries: 3, deadlineMs, onStatus }
    );
    const expiresAtMs = parseDropExpiresAtHeader(
      resp.headers.get("X-Drop-Expires-At")
    );
    const buf = await resp.arrayBuffer();
    return { bytes: new Uint8Array(buf), expiresAtMs };
  }

  public async batchGetChunks(
    dropId: string,
    start: number,
    count: number,
    deadlineMs: number,
    onStatus?: RetryStatusCallback
  ): Promise<GetChunkResult> {
    const url = buildApiUrl(
      this.origin,
      `/v1/drops/${encodeURIComponent(dropId)}/chunks?start=${start}&count=${count}`
    );
    const resp = await fetchWithRetry(
      url,
      { method: "GET" },
      { maxRetries: 3, deadlineMs, onStatus }
    );
    const expiresAtMs = parseDropExpiresAtHeader(
      resp.headers.get("X-Drop-Expires-At")
    );
    const buf = await resp.arrayBuffer();
    return { bytes: new Uint8Array(buf), expiresAtMs };
  }

  public async deleteDrop(dropId: string): Promise<number> {
    const url = buildApiUrl(this.origin, `/v1/drops/${encodeURIComponent(dropId)}`);
    const resp = await fetch(url, {
      method: "DELETE",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
    });
    return resp.status;
  }

  private adminHeaders(adminToken: string | null, hasJsonBody = false): Record<string, string> {
    const headers: Record<string, string> = {};
    if (hasJsonBody) {
      headers["Content-Type"] = "application/json";
    }
    if (adminToken) {
      headers["Authorization"] = `Bearer ${adminToken}`;
    }
    return headers;
  }

  public async getAdminStatus(adminToken: string | null = null): Promise<AdminStatusData> {
    const url = buildApiUrl(this.origin, "/admin/status");
    const resp = await fetch(url, {
      method: "GET",
      headers: this.adminHeaders(adminToken),
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
    });
    if (!resp.ok) throw await parseErrorResponse(resp);
    const env = (await resp.json()) as ApiEnvelope<AdminStatusData>;
    if (!env.data) throw new RelayHttpError(resp.status, "INTERNAL_ERROR", "Missing admin status");
    return env.data;
  }

  public async adminKeygen(adminToken: string | null = null): Promise<AdminKeygenData> {
    const url = buildApiUrl(this.origin, "/admin/keygen");
    const resp = await fetch(url, {
      method: "POST",
      headers: this.adminHeaders(adminToken, true),
      body: "{}",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
    });
    if (!resp.ok) throw await parseErrorResponse(resp);
    const env = (await resp.json()) as ApiEnvelope<AdminKeygenData>;
    if (!env.data) throw new RelayHttpError(resp.status, "INTERNAL_ERROR", "Missing keygen data");
    return env.data;
  }

  public async adminIssue(
    req: AdminIssueRequest,
    adminToken: string | null = null
  ): Promise<AdminIssueData> {
    const url = buildApiUrl(this.origin, "/admin/issue");
    const resp = await fetch(url, {
      method: "POST",
      headers: this.adminHeaders(adminToken, true),
      body: JSON.stringify(req),
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
    });
    if (!resp.ok) throw await parseErrorResponse(resp);
    const env = (await resp.json()) as ApiEnvelope<AdminIssueData>;
    if (!env.data) throw new RelayHttpError(resp.status, "INTERNAL_ERROR", "Missing issue data");
    return env.data;
  }

  public async adminConfig(
    req: AdminConfigRequest,
    adminToken: string | null = null
  ): Promise<AdminConfigData> {
    const url = buildApiUrl(this.origin, "/admin/config");
    const resp = await fetch(url, {
      method: "POST",
      headers: this.adminHeaders(adminToken, true),
      body: JSON.stringify(req),
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
    });
    if (!resp.ok) throw await parseErrorResponse(resp);
    const env = (await resp.json()) as ApiEnvelope<AdminConfigData>;
    if (!env.data) throw new RelayHttpError(resp.status, "INTERNAL_ERROR", "Missing config data");
    return env.data;
  }

  public async adminDrops(adminToken: string | null = null): Promise<AdminDropsData> {
    const url = buildApiUrl(this.origin, "/admin/drops");
    const resp = await fetch(url, {
      method: "GET",
      headers: this.adminHeaders(adminToken),
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
    });
    if (!resp.ok) throw await parseErrorResponse(resp);
    const env = (await resp.json()) as ApiEnvelope<AdminDropsData>;
    if (!env.data) throw new RelayHttpError(resp.status, "INTERNAL_ERROR", "Missing drops data");
    return env.data;
  }

  public async adminDeleteDrop(
    dbKey: string,
    adminToken: string | null = null
  ): Promise<void> {
    const url = buildApiUrl(this.origin, `/admin/drops/${encodeURIComponent(dbKey)}`);
    const resp = await fetch(url, {
      method: "DELETE",
      headers: this.adminHeaders(adminToken),
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
    });
    if (!resp.ok) throw await parseErrorResponse(resp);
  }
}

export function mapErrorToUxMessage(
  err: unknown,
  context: "send" | "receive"
): string {
  if (err instanceof RelayHttpError) {
    if (context === "receive") {
      if (
        err.status === 410 ||
        err.code === "DROP_GONE" ||
        err.status === 404 && err.code === "DROP_NOT_FOUND"
      ) {
        return "Link expired.";
      }
      if (err.status === 409 && err.code === "DROP_NOT_READY") {
        return "Upload is still in progress.";
      }
    }

    switch (err.code) {
      case "RATE_LIMITED":
        return err.retryAfterSecs
          ? `Rate limited. Please wait ${err.retryAfterSecs} seconds and try again.`
          : "Rate limited. Please wait and try again.";
      case "CHUNK_TOO_LARGE":
      case "DROP_TOO_LARGE":
        return err.message.startsWith("File too large")
          ? err.message
          : "File exceeds the relay size limit.";
      case "STORAGE_FULL":
        return "Relay storage is full. Try again later or use a different relay.";
      case "DROP_FINALIZED":
      case "CHUNK_OUT_OF_ORDER":
        return "Upload interrupted. Start a new drop.";
      case "POW_EXPIRED":
      case "POW_INVALID":
        return "Proof-of-work verification failed. Please try again.";
      case "LICENSE_REQUIRED":
        return "This relay requires a license code. Enter your license above, or use a free relay.";
      case "LICENSE_INVALID":
        return "License code is invalid or malformed.";
      case "LICENSE_EXPIRED":
        return "License code has expired.";
      case "LICENSE_NOT_YET_VALID":
        return "License code is not yet valid.";
      case "LICENSE_USED":
        return "This license code has already been used.";
      case "CHUNK_NOT_FOUND":
      case "INTERNAL_ERROR":
        return "Relay error. Try again.";
      case "NETWORK_ERROR":
        return "Network error. Check your connection and try again.";
      default:
        return context === "receive" && (err.status === 404 || err.status === 410)
          ? "Link expired."
          : "Relay error. Try again.";
    }
  }
  return "Decryption failed: invalid key or corrupted file.";
}
