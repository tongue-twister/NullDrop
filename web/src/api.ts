// Typed relay HTTP client with retry/backoff and exact error UX mapping.
// Every URL passes through buildApiUrl() so fragments can never be emitted.

import { t } from "./i18n";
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
  payment_enabled?: boolean;
  payment_url?: string;
  credits_enabled?: boolean;
  credit_unit_bytes?: number;
  max_credits_per_drop?: number;
  credit_ttl_long_multiplier?: number;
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
  payment_enabled: false,
  credits_enabled: false,
  credit_unit_bytes: 268_435_456,
  max_credits_per_drop: 0,
  credit_ttl_long_multiplier: 2,
};

export interface PaymentTier {
  id: string;
  label: string;
  price_cents: number;
  currency: string;
  credits?: number;
  max_drop_bytes: number;
  max_ttl_secs: number;
  valid_days: number;
}

export interface PaymentTiersData {
  provider: string;
  tiers: PaymentTier[];
}

export interface PaymentCheckoutData {
  invoice_id: string;
  claim_secret: string;
  checkout_url: string;
  tier?: string;
  amount_cents?: number;
  currency?: string;
  expires_at?: string;
}

export interface PaymentOrderData {
  invoice_id?: string;
  status: "pending" | "paid" | "expired";
  tier: string;
  units?: number;
  license_blob?: string;
  expires_at?: string;
}

export interface VendingEpochItem {
  kid: string;
  expires_at: string;
  rsa_spki_b64: string;
  spki_sha256: string;
  cert: string;
}

export interface VendingEpochsData {
  epochs: VendingEpochItem[];
}

export interface RelayEpochItem {
  kid: string;
  spki_sha256: string;
  expires_at: string;
}

export interface RelayCreditEpochsData {
  epochs: RelayEpochItem[];
}

export interface MintCreditsData {
  kid: string;
  epoch_cert: string;
  blind_signatures: string[];
}

export interface AttachCreditsData {
  credits_attached: number;
  max_drop_bytes: number;
}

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

export interface RelayStatusEpoch {
  kid: string;
  spki_sha256: string;
  expires_at: string;
}

export interface RelayStatusData {
  version: string;
  uptime_secs: number;
  credits_enabled: boolean;
  active_epochs: RelayStatusEpoch[];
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
          opts.onStatus?.(t("progress.rate_limited_retry", { s }));
          await sleepMs(1000, opts.signal);
        }
      } else {
        opts.onStatus?.(
          t("progress.transient_retry", { status: resp.status })
        );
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
      opts.onStatus?.(t("progress.network_retry"));
      await sleepMs(waitMs, opts.signal);
    }
  }
}

export class RelayClient {
  private readonly origin: string;

  constructor(origin: string) {
    this.origin = origin;
  }

  public async getCapabilities(
    onReachability?: (reachable: boolean) => void
  ): Promise<Capabilities> {
    const url = buildApiUrl(this.origin, "/v1/capabilities");
    try {
      const resp = await fetch(url, {
        method: "GET",
        credentials: "omit",
        referrerPolicy: "no-referrer",
        cache: "no-store",
      });
      onReachability?.(true);
      if (!resp.ok) {
        return { ...DEFAULT_CAPABILITIES };
      }
      const env = (await resp.json()) as ApiEnvelope<Capabilities>;
      if (!env.data) {
        return { ...DEFAULT_CAPABILITIES };
      }
      return env.data;
    } catch {
      onReachability?.(false);
      return { ...DEFAULT_CAPABILITIES };
    }
  }

  public async getStatus(): Promise<RelayStatusData> {
    const url = buildApiUrl(this.origin, "/v1/status");
    const resp = await fetch(url, {
      method: "GET",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
    });
    if (!resp.ok) {
      throw await parseErrorResponse(resp, false);
    }
    const env = (await resp.json()) as ApiEnvelope<RelayStatusData>;
    if (!env.data) {
      throw new RelayHttpError(resp.status, "INTERNAL_ERROR", "Missing status data");
    }
    return env.data;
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
    opts?: {
      ttlSecs?: number;
      license?: string;
      credits?: string[];
      epochCert?: string;
    }
  ): Promise<CreateDropData> {
    const url = buildApiUrl(this.origin, "/v1/drops");
    const payload: {
      pow: { nonce: string; counter: number };
      ttl_secs?: number;
      license?: string;
      credits?: string[];
      epoch_cert?: string;
    } = { pow: { nonce, counter } };
    if (opts?.ttlSecs !== undefined) {
      payload.ttl_secs = opts.ttlSecs;
    }
    if (opts?.license) {
      payload.license = opts.license;
    }
    if (opts?.credits && opts.credits.length > 0) {
      payload.credits = opts.credits;
    }
    if (opts?.epochCert) {
      payload.epoch_cert = opts.epochCert;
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

  public async getRelayCreditEpochs(): Promise<RelayCreditEpochsData> {
    const url = buildApiUrl(this.origin, "/v1/credits/epochs");
    const resp = await fetch(url, {
      method: "GET",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
    });
    if (!resp.ok) throw await parseErrorResponse(resp);
    const env = (await resp.json()) as ApiEnvelope<RelayCreditEpochsData>;
    if (!env.data) {
      throw new RelayHttpError(
        resp.status,
        "INTERNAL_ERROR",
        "Missing relay credit epochs data"
      );
    }
    return env.data;
  }

  public async attachDropCredits(
    dropId: string,
    credits: string[],
    epochCert?: string,
    onStatus?: RetryStatusCallback,
    signal?: AbortSignal
  ): Promise<AttachCreditsData> {
    const url = buildApiUrl(
      this.origin,
      `/v1/drops/${encodeURIComponent(dropId)}/credits`
    );
    const payload: { credits: string[]; epoch_cert?: string } = { credits };
    if (epochCert) {
      payload.epoch_cert = epochCert;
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
    const env = (await resp.json()) as ApiEnvelope<AttachCreditsData>;
    if (!env.data) {
      throw new RelayHttpError(
        resp.status,
        "INTERNAL_ERROR",
        "Missing attach credits response"
      );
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

  private normalizePaymentBasePath(paymentPath: string): string {
    const trimmed = paymentPath.trim().replace(/\/+$/, "");
    if (!trimmed.startsWith("/") || trimmed.startsWith("//")) {
      throw new RelayHttpError(400, "INVALID_PAYMENT_URL", "Invalid payment path");
    }
    return trimmed;
  }

  public async getPaymentTiers(paymentPath: string): Promise<PaymentTiersData> {
    const base = this.normalizePaymentBasePath(paymentPath);
    const url = buildApiUrl(this.origin, `${base}/tiers`);
    const resp = await fetch(url, {
      method: "GET",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
    });
    if (!resp.ok) throw await parseErrorResponse(resp);
    const env = (await resp.json()) as ApiEnvelope<PaymentTiersData>;
    if (!env.data) {
      throw new RelayHttpError(resp.status, "INTERNAL_ERROR", "Missing tiers data");
    }
    return env.data;
  }

  public async createPaymentCheckout(
    paymentPath: string,
    tier: string
  ): Promise<PaymentCheckoutData> {
    const base = this.normalizePaymentBasePath(paymentPath);
    const url = buildApiUrl(this.origin, `${base}/checkout`);
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tier }),
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
    });
    if (!resp.ok) throw await parseErrorResponse(resp);
    const env = (await resp.json()) as ApiEnvelope<PaymentCheckoutData>;
    if (!env.data) {
      throw new RelayHttpError(resp.status, "INTERNAL_ERROR", "Missing checkout data");
    }
    return env.data;
  }

  public async pollPaymentOrder(
    paymentPath: string,
    invoiceId: string,
    claimSecret: string
  ): Promise<PaymentOrderData> {
    const base = this.normalizePaymentBasePath(paymentPath);
    const url = buildApiUrl(
      this.origin,
      `${base}/orders/${encodeURIComponent(invoiceId)}`
    );
    const resp = await fetch(url, {
      method: "GET",
      headers: { Authorization: `Bearer ${claimSecret}` },
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
    });
    if (!resp.ok) throw await parseErrorResponse(resp);
    const env = (await resp.json()) as ApiEnvelope<PaymentOrderData>;
    if (!env.data) {
      throw new RelayHttpError(resp.status, "INTERNAL_ERROR", "Missing order data");
    }
    return env.data;
  }

  public async getPaymentEpochs(paymentPath: string): Promise<VendingEpochsData> {
    const base = this.normalizePaymentBasePath(paymentPath);
    const url = buildApiUrl(this.origin, `${base}/epochs`);
    let resp: Response;
    try {
      resp = await fetch(url, {
        method: "GET",
        credentials: "omit",
        referrerPolicy: "no-referrer",
        cache: "no-store",
      });
    } catch {
      throw new RelayHttpError(0, "NETWORK_ERROR", "Network error.");
    }
    if (!resp.ok) throw await parseErrorResponse(resp);
    const env = (await resp.json()) as ApiEnvelope<VendingEpochsData>;
    if (!env.data) {
      throw new RelayHttpError(
        resp.status,
        "INTERNAL_ERROR",
        "Missing epochs data"
      );
    }
    return env.data;
  }

  public async mintPaymentCredits(
    paymentPath: string,
    invoiceId: string,
    claimSecret: string,
    kid: string,
    blindedMessages: string[]
  ): Promise<MintCreditsData> {
    const base = this.normalizePaymentBasePath(paymentPath);
    const url = buildApiUrl(
      this.origin,
      `${base}/orders/${encodeURIComponent(invoiceId)}/mint`
    );
    let resp: Response;
    try {
      resp = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${claimSecret}`,
        },
        body: JSON.stringify({ kid, blinded_messages: blindedMessages }),
        credentials: "omit",
        referrerPolicy: "no-referrer",
        cache: "no-store",
      });
    } catch {
      throw new RelayHttpError(0, "NETWORK_ERROR", "Network error.");
    }
    if (!resp.ok) throw await parseErrorResponse(resp);
    const env = (await resp.json()) as ApiEnvelope<MintCreditsData>;
    if (!env.data) {
      throw new RelayHttpError(resp.status, "INTERNAL_ERROR", "Missing mint data");
    }
    return env.data;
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

export interface ErrorUx {
  title: string;
  detail: string;
  code?: string;
}

export function mapErrorToUx(
  err: unknown,
  context: "send" | "receive"
): ErrorUx {
  if (err instanceof RelayHttpError) {
    const statusCode = err.status > 0 ? String(err.status) : err.code;
    if (context === "receive") {
      if (
        err.status === 410 ||
        err.code === "DROP_GONE" ||
        (err.status === 404 && err.code === "DROP_NOT_FOUND")
      ) {
        return {
          title: t("error.expired"),
          detail: t("error.expired_detail"),
          code: statusCode,
        };
      }
      if (err.status === 409 && err.code === "DROP_NOT_READY") {
        return {
          title: t("error.not_ready"),
          detail: t("error.not_ready_detail"),
          code: statusCode,
        };
      }
    }

    switch (err.code) {
      case "RATE_LIMITED":
        return {
          title: err.retryAfterSecs
            ? t("error.rate_limited_secs", { seconds: err.retryAfterSecs })
            : t("error.rate_limited"),
          detail: t("error.rate_limited_detail"),
          code: statusCode,
        };
      case "CHUNK_TOO_LARGE":
      case "DROP_TOO_LARGE":
        return {
          title: err.message.startsWith("File too large")
            ? err.message
            : t("error.too_large"),
          detail: t("error.too_large_detail"),
          code: statusCode,
        };
      case "STORAGE_FULL":
        return {
          title: t("error.storage_full"),
          detail: t("error.storage_full_detail"),
          code: statusCode,
        };
      case "DROP_FINALIZED":
      case "CHUNK_OUT_OF_ORDER":
        return {
          title: t("error.upload_interrupted"),
          detail: t("error.upload_interrupted_detail"),
          code: statusCode,
        };
      case "POW_EXPIRED":
      case "POW_INVALID":
        return {
          title: t("error.pow_failed"),
          detail: t("error.pow_failed_detail"),
          code: statusCode,
        };
      case "LICENSE_REQUIRED":
        return {
          title: t("error.license_required"),
          detail: t("error.license_required_detail"),
          code: statusCode,
        };
      case "LICENSE_INVALID":
        return {
          title: t("error.license_invalid"),
          detail: t("error.license_invalid_detail"),
          code: statusCode,
        };
      case "LICENSE_EXPIRED":
        return {
          title: t("error.license_expired"),
          detail: t("error.license_expired_detail"),
          code: statusCode,
        };
      case "LICENSE_NOT_YET_VALID":
        return {
          title: t("error.license_not_yet_valid"),
          detail: t("error.license_not_yet_valid_detail"),
          code: statusCode,
        };
      case "LICENSE_USED":
        return {
          title: t("error.license_used"),
          detail: t("error.license_used_detail"),
          code: statusCode,
        };
      case "CREDIT_USED":
        return {
          title: t("error.credit_used"),
          detail: t("error.credit_used_detail"),
          code: statusCode,
        };
      case "CREDIT_INVALID":
        return {
          title: t("error.credit_invalid"),
          detail: t("error.credit_invalid_detail"),
          code: statusCode,
        };
      case "CREDIT_EXPIRED":
        return {
          title: t("error.credit_expired"),
          detail: t("error.credit_expired_detail"),
          code: statusCode,
        };
      case "CREDIT_LIMIT_EXCEEDED":
        return {
          title: t("error.credit_limit_exceeded"),
          detail: t("error.credit_limit_exceeded_detail"),
          code: statusCode,
        };
      case "EPOCH_UNKNOWN":
        return {
          title: t("error.epoch_unknown"),
          detail: t("error.epoch_unknown_detail"),
          code: statusCode,
        };
      case "EPOCH_CERT_INVALID":
        return {
          title: t("error.epoch_cert_invalid"),
          detail: t("error.epoch_cert_invalid_detail"),
          code: statusCode,
        };
      case "INSUFFICIENT_CREDITS":
        return {
          title: t("error.insufficient_credits"),
          detail: err.message || t("error.insufficient_credits_detail"),
          code: statusCode,
        };
      case "CHUNK_NOT_FOUND":
      case "INTERNAL_ERROR":
        return {
          title: t("error.relay"),
          detail:
            context === "receive" ? t("error.relay_detail") : t("error.retry"),
          code: statusCode,
        };
      case "NETWORK_ERROR":
        return {
          title: t("error.network"),
          detail: t("error.network_detail"),
          code: "network",
        };
      default:
        if (context === "receive" && (err.status === 404 || err.status === 410)) {
          return {
            title: t("error.expired"),
            detail: t("error.expired_detail"),
            code: statusCode,
          };
        }
        return {
          title: t("error.relay"),
          detail:
            context === "receive" ? t("error.relay_detail") : t("error.retry"),
          code: statusCode,
        };
    }
  }
  if (
    (err instanceof Error && err.message.includes("header version mismatch")) ||
    (typeof err === "string" && err.includes("header version mismatch"))
  ) {
    return {
      title: t("error.newer_version"),
      detail: t("error.newer_version_detail"),
      code: "version",
    };
  }
  return {
    title: t("error.decryption_failed"),
    detail: t("error.decryption_failed_detail"),
    code: "decrypt",
  };
}

export function isPausableUploadError(err: unknown): boolean {
  if (!(err instanceof RelayHttpError)) {
    return false;
  }
  return err.code === "NETWORK_ERROR" || err.status === 429 || err.status >= 500;
}

export function mapErrorToUxMessage(
  err: unknown,
  context: "send" | "receive"
): string {
  return mapErrorToUx(err, context).title;
}
