// NullDrop web client entrypoint (vanilla TS + WebCrypto + WASM).
// Zero browser storage by default (narrow opt-in passbook exception under
// "nulldrop_passbook_v1" for unspent ndc1. tokens only), zero console logging
// of secrets/fragments/plaintext, zero analytics/CDN, fragment stripped on load.

import initWasm, {
  generateFileKey,
  Sha256Stream,
} from "../../crates/crypto/pkg/nulldrop_crypto.js";
import { AsyncStreamOpener, AsyncStreamSealer } from "./crypto.js";
import { QrCode } from "../vendor/qrcodegen/qrcodegen";
import { EFF_LARGE_WORDLIST } from "./assets/eff_wordlist";
import {
  type AdminDropItem,
  type AdminLicenseConfig,
  type AdminStatusData,
  type Capabilities,
  DEFAULT_CAPABILITIES,
  isPausableUploadError,
  mapErrorToUx,
  type PaymentTier,
  RelayClient,
  RelayHttpError,
} from "./api";
import {
  type BlindedMessageState,
  blindMessage,
  checkSufficientBalance,
  choosePreferredEpoch,
  CREDIT_TTL_LONG_MULTIPLIER,
  CREDIT_UNIT_BYTES,
  creditsRequired,
  crossCheckEpochKeys,
  exactPurbWireV2,
  formatCreditsAsGib,
  formatCreditToken,
  formatPassbook,
  maxGibForDrop,
  parsePassbook,
  selectCreditBatches,
  ttlMultiplierForSecs,
  unblindAndVerify,
  unitsForWireBytes,
} from "./blind_rsa";
import {
  detectLang,
  getLang,
  hydrate,
  isSupportedLang,
  type Lang,
  setLang,
  t,
} from "./i18n";
import {
  base64UrlDecode,
  buildApiUrl,
  buildProtectedShareUrl,
  buildShareUrl,
  defaultFilename,
  DROP_ID_RE,
  parseReceiveLocation,
  type ProtectedFragment,
  type ReceiveParseResult,
  sanitizeFilename,
  shouldStripReceiveFragment,
  zeroize,
} from "./url";

export { buildApiUrl, EFF_LARGE_WORDLIST, sanitizeFilename };

const PASSBOOK_STORAGE_KEY = "nulldrop_passbook_v1";

/**
 * Narrow Rule 7 opt-in persistence helper: ONLY touches literal key
 * `"nulldrop_passbook_v1"` and ONLY stores validated `ndc1.` passbook tokens
 * (+ matching `# epoch_cert:` headers). Never stores keys, fragments, drop IDs,
 * filenames, passwords, or `ndl1.` licenses.
 */
function loadRememberedCredits(): ReturnType<typeof parsePassbook> | null {
  let raw: string | null = null;
  try {
    if (typeof window === "undefined" || !window.localStorage) return null;
    raw = window.localStorage.getItem(PASSBOOK_STORAGE_KEY);
  } catch {
    return null;
  }
  if (!raw || !raw.trim()) return null;
  try {
    const parsed = parsePassbook(raw);
    if (parsed.credits.length === 0) {
      clearRememberedCredits();
      return null;
    }
    return parsed;
  } catch {
    clearRememberedCredits();
    return null;
  }
}

function saveRememberedCredits(
  credits: readonly string[],
  epochCerts: Readonly<Record<string, string>>
): void {
  try {
    if (typeof window === "undefined" || !window.localStorage) return;
    if (credits.length === 0) {
      window.localStorage.removeItem(PASSBOOK_STORAGE_KEY);
      return;
    }
    const validated = parsePassbook(formatPassbook(credits, epochCerts));
    if (validated.credits.length === 0) {
      window.localStorage.removeItem(PASSBOOK_STORAGE_KEY);
      return;
    }
    window.localStorage.setItem(
      PASSBOOK_STORAGE_KEY,
      formatPassbook(validated.credits, validated.epochCerts)
    );
  } catch {
    // Storage unavailable (private mode / quota) — stay purely in memory.
  }
}

function clearRememberedCredits(): void {
  try {
    if (typeof window === "undefined" || !window.localStorage) return;
    window.localStorage.removeItem(PASSBOOK_STORAGE_KEY);
  } catch {
    // Ignore storage errors.
  }
}

const HEADER_LEN = 40;
const THROUGHPUT_INTERVAL_MS = 500;
const PROGRESS_THROTTLE_MS = 150;
const LARGE_FILE_FALLBACK_WARN_BYTES = 500 * 1024 * 1024;
const COPY_FEEDBACK_MS = 2000;
export const MAX_WEB_MULTI_FILES = 20;
export const MAX_METADATA_BYTES = 4096;
export const TEXT_PREVIEW_MAX_BYTES = 1024 * 1024;

export interface BuyClaimFragment {
  invoiceId: string;
  claimSecret: string;
}

const BUY_CLAIM_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const BUY_CLAIM_SECRET_RE = /^[A-Za-z0-9_-]{16,128}$/;

export function parseBuyClaimFragment(hash: string): BuyClaimFragment | null {
  const raw = hash.startsWith("#") ? hash.slice(1) : hash;
  if (!raw.startsWith("buy-claim=")) {
    return null;
  }
  const rest = raw.slice("buy-claim=".length);
  const parts = rest.split(".");
  if (parts.length !== 2) {
    return null;
  }
  const [invoiceId, claimSecret] = parts;
  if (!BUY_CLAIM_ID_RE.test(invoiceId) || !BUY_CLAIM_SECRET_RE.test(claimSecret)) {
    return null;
  }
  return { invoiceId, claimSecret };
}

export function estimateV2WireBytes(
  plaintextBytes: number,
  metadataBytes = MAX_METADATA_BYTES
): number {
  if (!Number.isFinite(plaintextBytes) || plaintextBytes < 0) {
    return 0;
  }
  const HEADER = 40n;
  const CHUNK = 65_536n;
  const TAG = 16n;
  const FRAME_MAX = CHUNK + TAG;
  const meta = BigInt(
    Math.min(MAX_METADATA_BYTES, Math.max(0, Math.floor(metadataBytes)))
  );
  const unpaddedLen = 12n + meta + BigInt(Math.ceil(plaintextBytes));
  const minChunks = (unpaddedLen + CHUNK - 1n) / CHUNK;
  const unpaddedTotal = HEADER + unpaddedLen + TAG * minChunks;

  const nextPurbBucket = (needed: bigint): bigint => {
    let best: bigint | null = null;
    for (let e = 0n; e < 48n; e++) {
      const base = 1n << e;
      let m = (needed + base - 1n) / base;
      if (m < 1n) m = 1n;
      if (m > 255n) continue;
      const cand = m * base;
      if (cand >= needed && (best === null || cand < best)) {
        best = cand;
      }
    }
    return best ?? needed;
  };

  let bucket = nextPurbBucket(unpaddedTotal);
  for (let guard = 0; guard < 256; guard++) {
    const body = bucket > HEADER ? bucket - HEADER : 0n;
    const minFromBucket = (body + FRAME_MAX - 1n) / FRAME_MAX;
    let n = minChunks > minFromBucket ? minChunks : minFromBucket;
    while (n <= 0xffffffffn) {
      const overhead = HEADER + TAG * n;
      if (bucket < overhead) break;
      const paddedLen = bucket - overhead;
      if (paddedLen < unpaddedLen) break;
      const neededChunks = (paddedLen + CHUNK - 1n) / CHUNK;
      if (neededChunks === n) {
        return Number(bucket);
      }
      if (neededChunks < n) break;
      n += 1n;
    }
    const nextBucket = nextPurbBucket(bucket + 1n);
    if (nextBucket <= bucket) break;
    bucket = nextBucket;
  }
  return Number(unpaddedTotal);
}

export function recommendTierForSize(
  bytes: number,
  tiers: readonly PaymentTier[]
): PaymentTier | null {
  if (!Number.isFinite(bytes) || bytes <= 0 || tiers.length === 0) {
    return null;
  }
  const requiredWireBytes = estimateV2WireBytes(bytes);
  const fitting = tiers
    .filter((tier) => tier.max_drop_bytes >= requiredWireBytes)
    .sort((a, b) => {
      if (a.max_drop_bytes !== b.max_drop_bytes) {
        return a.max_drop_bytes - b.max_drop_bytes;
      }
      return a.price_cents - b.price_cents;
    });
  return fitting.length > 0 ? fitting[0] : null;
}

export function isSameOriginPaymentPath(paymentUrl: string | undefined): boolean {
  if (typeof paymentUrl !== "string") {
    return false;
  }
  const trimmed = paymentUrl.trim();
  if (!trimmed.startsWith("/") || trimmed.startsWith("//")) {
    return false;
  }
  if (
    trimmed.includes("..") ||
    trimmed.includes("?") ||
    trimmed.includes("#") ||
    trimmed.includes("\\") ||
    /[\u0000-\u001f\u007f]/.test(trimmed)
  ) {
    return false;
  }
  return true;
}

export function isSafeCheckoutUrl(url: string): boolean {
  const trimmed = url.trim();
  if (!trimmed || /[\u0000-\u001f\u007f\\]/.test(trimmed)) {
    return false;
  }
  if (trimmed.startsWith("/") && !trimmed.startsWith("//")) {
    return !trimmed.includes("..");
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.username || parsed.password) {
      return false;
    }
    if (parsed.protocol === "https:") {
      return parsed.hostname.length > 0;
    }
    if (parsed.protocol === "http:") {
      const host = parsed.hostname.toLowerCase();
      return host === "127.0.0.1" || host === "localhost" || host === "[::1]" || host === "::1";
    }
    return false;
  } catch {
    return false;
  }
}

export function formatTierPrice(priceCents: number, currency: string): string {
  const whole = Math.floor(priceCents / 100);
  const rem = Math.abs(priceCents % 100);
  const amount = rem === 0 ? String(whole) : `${whole}.${String(rem).padStart(2, "0")}`;
  const cur = currency.trim().toUpperCase();
  if (cur === "EUR") return `€${amount}`;
  if (cur === "USD") return `$${amount}`;
  if (cur === "GBP") return `£${amount}`;
  return `${amount} ${cur}`;
}

export interface BundleFileEntry {
  name: string;
  size: number;
  mime?: string;
}

export interface BundleManifest {
  kind: "bundle";
  files: BundleFileEntry[];
}

export interface DecryptedBundleFile {
  name: string;
  size: number;
  mime: string;
  blob: Blob;
}

export type BundleValidationCode =
  | "invalid_filename"
  | "duplicate_filename"
  | "metadata_too_large"
  | "invalid_manifest";

export class BundleValidationError extends Error {
  public readonly code: BundleValidationCode;
  public readonly title: string;
  public readonly detail: string;

  constructor(code: BundleValidationCode, title: string, detail: string) {
    super(title);
    this.name = "BundleValidationError";
    this.code = code;
    this.title = title;
    this.detail = detail;
  }
}

export function syntheticBundleFilename(index: number): string {
  return `file-${String(index + 1).padStart(2, "0")}.bin`;
}

export function buildBundleMetadataJson(
  files: ReadonlyArray<{ name: string; size: number; type?: string }>,
  omitFilename = false
): { metadataJson: string; manifest: BundleManifest; totalSize: number } {
  if (files.length === 0) {
    throw new BundleValidationError(
      "invalid_manifest",
      t("error.bundle_invalid_manifest"),
      t("error.bundle_invalid_manifest_detail")
    );
  }

  const seenLower = new Set<string>();
  const entries: BundleFileEntry[] = [];
  let totalSize = 0;

  for (let i = 0; i < files.length; i++) {
    const f = files[i];
    if (!Number.isSafeInteger(f.size) || f.size < 0) {
      throw new BundleValidationError(
        "invalid_manifest",
        t("error.bundle_invalid_manifest"),
        t("error.bundle_invalid_manifest_detail")
      );
    }

    const safeName = omitFilename
      ? syntheticBundleFilename(i)
      : sanitizeFilename(f.name);
    if (!safeName) {
      throw new BundleValidationError(
        "invalid_filename",
        t("error.bundle_invalid_filename", { name: f.name }),
        t("error.bundle_invalid_filename_detail")
      );
    }

    const lower = safeName.toLowerCase();
    if (seenLower.has(lower)) {
      throw new BundleValidationError(
        "duplicate_filename",
        t("error.bundle_duplicate_filename", { name: safeName }),
        t("error.bundle_duplicate_filename_detail")
      );
    }
    seenLower.add(lower);

    totalSize += f.size;
    if (!Number.isSafeInteger(totalSize)) {
      throw new BundleValidationError(
        "invalid_manifest",
        t("error.bundle_invalid_manifest"),
        t("error.bundle_invalid_manifest_detail")
      );
    }

    const entry: BundleFileEntry = { name: safeName, size: f.size };
    if (!omitFilename && f.type && f.type.length > 0) {
      entry.mime = f.type;
    }
    entries.push(entry);
  }

  const manifest: BundleManifest = { kind: "bundle", files: entries };
  const metadataJson = JSON.stringify(manifest);
  const utf8Len = new TextEncoder().encode(metadataJson).length;
  if (utf8Len > MAX_METADATA_BYTES) {
    throw new BundleValidationError(
      "metadata_too_large",
      t("error.bundle_metadata_too_large"),
      t("error.bundle_metadata_too_large_detail")
    );
  }

  return { metadataJson, manifest, totalSize };
}

export function parseBundleManifest(
  metadataJson: string,
  declaredLen: number | undefined
): BundleManifest {
  const invalid = (): BundleValidationError =>
    new BundleValidationError(
      "invalid_manifest",
      t("error.bundle_invalid_manifest"),
      t("error.bundle_invalid_manifest_detail")
    );

  if (
    typeof declaredLen !== "number" ||
    !Number.isSafeInteger(declaredLen) ||
    declaredLen < 0
  ) {
    throw invalid();
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(metadataJson);
  } catch {
    throw invalid();
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw invalid();
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.kind !== "bundle" || !Array.isArray(obj.files) || obj.files.length === 0) {
    throw invalid();
  }

  const seenLower = new Set<string>();
  const validated: BundleFileEntry[] = [];
  let sum = 0;

  for (const raw of obj.files) {
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
      throw invalid();
    }
    const item = raw as Record<string, unknown>;
    if (typeof item.name !== "string" || item.name.length === 0) {
      throw invalid();
    }
    const safeName = sanitizeFilename(item.name);
    if (!safeName || safeName !== item.name) {
      throw invalid();
    }
    const lower = safeName.toLowerCase();
    if (seenLower.has(lower)) {
      throw invalid();
    }
    seenLower.add(lower);

    if (
      typeof item.size !== "number" ||
      !Number.isSafeInteger(item.size) ||
      item.size < 0
    ) {
      throw invalid();
    }
    sum += item.size;
    if (!Number.isSafeInteger(sum)) {
      throw invalid();
    }

    if (item.mime !== undefined && typeof item.mime !== "string") {
      throw invalid();
    }

    const entry: BundleFileEntry = { name: safeName, size: item.size };
    if (typeof item.mime === "string" && item.mime.length > 0) {
      entry.mime = item.mime;
    }
    validated.push(entry);
  }

  if (sum !== declaredLen) {
    throw invalid();
  }

  return { kind: "bundle", files: validated };
}

export type ParsedV2Metadata =
  | { kind: "none" }
  | { kind: "single"; filename: string | null }
  | { kind: "bundle"; manifest: BundleManifest };

export function parseV2Metadata(
  metadataJson: string | undefined,
  declaredLen?: number
): ParsedV2Metadata {
  if (!metadataJson) {
    return { kind: "none" };
  }
  const parsed = JSON.parse(metadataJson) as Record<string, unknown>;
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Invalid metadata JSON");
  }
  if (parsed.kind === "bundle") {
    return {
      kind: "bundle",
      manifest: parseBundleManifest(metadataJson, declaredLen),
    };
  }
  if (parsed.kind !== undefined) {
    throw new BundleValidationError(
      "invalid_manifest",
      t("error.bundle_invalid_manifest"),
      t("error.bundle_invalid_manifest_detail")
    );
  }
  const filename =
    typeof parsed.filename === "string"
      ? sanitizeFilename(parsed.filename)
      : null;
  return { kind: "single", filename };
}

export function sliceBundleBlobs(
  chunks: readonly Uint8Array[],
  manifest: BundleManifest
): DecryptedBundleFile[] {
  const expectedTotal = manifest.files.reduce((acc, f) => acc + f.size, 0);
  const actualTotal = chunks.reduce((acc, c) => acc + c.byteLength, 0);
  if (actualTotal !== expectedTotal) {
    throw new BundleValidationError(
      "invalid_manifest",
      t("error.bundle_invalid_manifest"),
      t("error.bundle_invalid_manifest_detail")
    );
  }

  const masterBlob = new Blob(chunks.map((c) => new Uint8Array(c)));
  const out: DecryptedBundleFile[] = [];
  let offset = 0;
  for (const entry of manifest.files) {
    const mime = entry.mime || "application/octet-stream";
    const blob = masterBlob.slice(
      offset,
      offset + entry.size,
      "application/octet-stream"
    );
    offset += entry.size;
    out.push({
      name: entry.name,
      size: entry.size,
      mime,
      blob,
    });
  }
  return out;
}

export async function readConcatSlice(
  files: readonly File[],
  offset: number,
  length: number
): Promise<Uint8Array> {
  if (length === 0) {
    return new Uint8Array(0);
  }
  const out = new Uint8Array(length);
  let remaining = length;
  let outPos = 0;
  let skip = offset;

  for (const f of files) {
    if (remaining === 0) break;
    if (skip >= f.size) {
      skip -= f.size;
      continue;
    }
    const take = Math.min(remaining, f.size - skip);
    if (take > 0) {
      const buf = await f.slice(skip, skip + take).arrayBuffer();
      const bytes = new Uint8Array(buf);
      out.set(bytes, outPos);
      outPos += bytes.length;
      remaining -= bytes.length;
    }
    skip = 0;
  }

  if (remaining !== 0) {
    throw new Error("Unexpected EOF while reading files");
  }
  return out;
}

export function generatePassphrase(words: 4 | 5 | 6 = 5): {
  passphrase: string;
  entropyBits: number;
} {
  const listLen = EFF_LARGE_WORDLIST.length;
  const maxUnbiased = Math.floor(0x1_0000_0000 / listLen) * listLen;
  const chosen: string[] = [];
  const buf = new Uint32Array(1);
  while (chosen.length < words) {
    crypto.getRandomValues(buf);
    if (buf[0] < maxUnbiased) {
      chosen.push(EFF_LARGE_WORDLIST[buf[0] % listLen]);
    }
  }
  return {
    passphrase: chosen.join("-"),
    entropyBits: Math.round(words * Math.log2(listLen)),
  };
}

export function decodeTextPreview(bytes: Uint8Array): string | null {
  if (bytes.byteLength >= TEXT_PREVIEW_MAX_BYTES) {
    return null;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

export function buildTextModeFile(text: string, rawName: string): File {
  const trimmedName = rawName.trim();
  const filename = trimmedName.length > 0 ? trimmedName : "note.txt";
  const utf8Bytes = new TextEncoder().encode(text);
  return new File([utf8Bytes], filename, { type: "text/plain" });
}

export function buildV2MetadataJson(
  rawFilename?: string,
  mime?: string
): string {
  const obj: { filename?: string; mime?: string } = {};
  if (rawFilename) {
    const safe = sanitizeFilename(rawFilename);
    if (safe) {
      obj.filename = safe;
    }
  }
  if (mime && mime.length > 0) {
    obj.mime = mime;
  }
  if (!obj.filename && !obj.mime) {
    return "";
  }
  return JSON.stringify(obj);
}

export function parseV2MetadataFilename(
  metadataJson: string | undefined
): string | null {
  if (!metadataJson) {
    return null;
  }
  const parsed = JSON.parse(metadataJson) as { filename?: unknown };
  if (typeof parsed !== "object" || parsed === null) {
    throw new Error("Invalid metadata JSON");
  }
  if (typeof parsed.filename === "string") {
    return sanitizeFilename(parsed.filename);
  }
  return null;
}

export interface FileSelectionResult {
  files: File[];
  capped: boolean;
  licenseForcedSingle: boolean;
}

export function selectFilesWithRules(
  rawFiles: readonly File[],
  _licenseActive: boolean
): FileSelectionResult {
  if (rawFiles.length === 0) {
    return { files: [], capped: false, licenseForcedSingle: false };
  }
  if (rawFiles.length > MAX_WEB_MULTI_FILES) {
    return {
      files: rawFiles.slice(0, MAX_WEB_MULTI_FILES),
      capped: true,
      licenseForcedSingle: false,
    };
  }
  return {
    files: Array.from(rawFiles),
    capped: false,
    licenseForcedSingle: false,
  };
}

export function isUploadPausable(err: unknown): boolean {
  return isPausableUploadError(err);
}

interface FsaWritableStream {
  write(data: BufferSource): Promise<void>;
  close(): Promise<void>;
  abort(): Promise<void>;
}

interface FsaFileHandle {
  createWritable(): Promise<FsaWritableStream>;
}

interface FsaOpenFileHandle {
  getFile(): Promise<File>;
  createWritable(): Promise<FsaWritableStream>;
}

interface WindowWithFsa extends Window {
  showSaveFilePicker?: (options?: {
    suggestedName?: string;
  }) => Promise<FsaFileHandle>;
  showOpenFilePicker?: (options?: {
    multiple?: boolean;
    types?: Array<{
      description?: string;
      accept: Record<string, string[]>;
    }>;
  }) => Promise<FsaOpenFileHandle[]>;
}

let wasmReadyPromise: Promise<void> | null = null;
// Admin bearer token held in JS memory only (cleared on reload; never persisted).
let adminToken: string | null = null;
// Theme override held in JS memory only (zero browser storage; Rule 7).
let themeOverride: "light" | "dark" | null = null;
// Active AbortController for initReceiveView listeners (prevents duplicates on SPA open).
let receiveViewAbort: AbortController | null = null;
// Current receive-view language refresh hook (single slot, no duplicate accumulation).
let activeReceiveLangRefresh: (() => void) | null = null;
// Callbacks invoked when the user switches EN <-> HU so dynamic text re-renders.
const onLangChangeCallbacks: Array<() => void> = [];

export function buildCliReceiveCommand(shareUrl: string): string {
  const stripped = shareUrl.replace(
    /[\u0000-\u001F\u007F-\u009F\u2028\u2029]/g,
    ""
  );
  const escaped = stripped.replace(/'/g, "'\\''");
  return `nulldrop receive '${escaped}'`;
}

export function formatEta(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) {
    return "";
  }
  if (seconds < 1) {
    return "<1s left";
  }
  const total = Math.round(seconds);
  if (total < 60) {
    return `~${total}s left`;
  }
  if (total < 3600) {
    const mins = Math.floor(total / 60);
    const secs = total % 60;
    return secs > 0 ? `~${mins}m ${secs}s left` : `~${mins}m left`;
  }
  const hours = Math.floor(total / 3600);
  const mins = Math.floor((total % 3600) / 60);
  return mins > 0 ? `~${hours}h ${mins}m left` : `~${hours}h left`;
}

export function formatAdminDropId(dbKey: string): string {
  return dbKey.slice(0, 16);
}

export function formatUptime(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const days = Math.floor(s / 86_400);
  const hours = Math.floor((s % 86_400) / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  if (days > 0) {
    return `${days}d ${hours}h ${mins}m`;
  }
  return `${hours}h ${mins}m ${secs}s`;
}

function ensureWasm(): Promise<void> {
  if (!wasmReadyPromise) {
    wasmReadyPromise = initWasm({
      module_or_path: "/assets/nulldrop_crypto_bg.wasm",
    }).then(() => undefined);
  }
  return wasmReadyPromise;
}

export function hasRequiredCapabilities(): boolean {
  return (
    typeof WebAssembly === "object" &&
    typeof WebAssembly.instantiate === "function" &&
    typeof crypto !== "undefined" &&
    typeof crypto.getRandomValues === "function" &&
    typeof Worker === "function"
  );
}

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) {
    throw new Error(`Missing element #${id}`);
  }
  return el as T;
}

function show(el: HTMLElement): void {
  el.classList.remove("hidden");
}

function hide(el: HTMLElement): void {
  el.classList.add("hidden");
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

const lastProgressPaintMs = new WeakMap<HTMLElement, number>();

function setProgress(
  fillEl: HTMLElement,
  labelEl: HTMLElement,
  percent: number,
  label: string,
  force = false
): void {
  const clamped = Math.max(0, Math.min(100, Math.round(percent)));
  const now = performance.now();
  const prev = lastProgressPaintMs.get(fillEl);
  if (
    !force &&
    clamped > 0 &&
    clamped < 100 &&
    prev !== undefined &&
    now - prev < PROGRESS_THROTTLE_MS
  ) {
    return;
  }
  lastProgressPaintMs.set(fillEl, now);
  fillEl.style.width = `${clamped}%`;
  labelEl.textContent = label;
  if (typeof fillEl.closest === "function") {
    const progressBar = fillEl.closest('[role="progressbar"]');
    if (progressBar) {
      progressBar.setAttribute("aria-valuenow", String(clamped));
    }
  }
}

function setEngineBadge(
  badgeEl: HTMLElement | null,
  usingWebCrypto: boolean | null
): void {
  if (!badgeEl) return;
  if (usingWebCrypto === null) {
    badgeEl.textContent = "";
    delete badgeEl.dataset.i18n;
    hide(badgeEl);
    return;
  }
  const key = usingWebCrypto ? "crypto.engine.webcrypto" : "crypto.engine.wasm";
  badgeEl.dataset.i18n = key;
  badgeEl.textContent = t(key);
  show(badgeEl);
}

function renderTextWithAccentHash(el: HTMLElement, text: string): void {
  el.textContent = "";
  const parts = text.split("#");
  parts.forEach((part, idx) => {
    if (idx > 0) {
      const hashSpan = document.createElement("span");
      hashSpan.className = "url-hash-glyph";
      hashSpan.textContent = "#";
      el.appendChild(hashSpan);
    }
    if (part.length > 0) {
      el.appendChild(document.createTextNode(part));
    }
  });
}

function renderSplitUrl(
  container: HTMLElement,
  basePart: string,
  fragmentPart: string,
  isProtected: boolean
): void {
  container.textContent = "";

  const left = document.createElement("div");
  left.className = "split-url__left";
  const leftVal = document.createElement("p");
  leftVal.className = "split-url__value";
  leftVal.textContent = basePart;
  const leftCap = document.createElement("p");
  leftCap.className = "split-url__caption";
  leftCap.dataset.i18n = "split_url.sent_to_relay";
  leftCap.textContent = t("split_url.sent_to_relay");
  left.appendChild(leftVal);
  left.appendChild(leftCap);

  const right = document.createElement("div");
  right.className = "split-url__right";
  const rightVal = document.createElement("p");
  rightVal.className = "split-url__value";
  const hashSpan = document.createElement("span");
  hashSpan.className = "split-url__hash";
  hashSpan.textContent = "#";
  rightVal.appendChild(hashSpan);
  rightVal.appendChild(document.createTextNode(fragmentPart));
  const rightCap = document.createElement("p");
  rightCap.className = "split-url__caption";
  const capKey = isProtected
    ? "split_url.password_locked"
    : "split_url.never_sent";
  rightCap.dataset.i18n = capKey;
  rightCap.textContent = t(capKey);
  right.appendChild(rightVal);
  right.appendChild(rightCap);

  container.appendChild(left);
  container.appendChild(right);
}

export function createThroughputTracker(
  initialDoneBytes = 0,
  nowFn: () => number = () => performance.now()
): {
  format: (doneBytes: number, totalBytes: number, force?: boolean) => string;
} {
  const startMs = nowFn();
  let lastUpdateMs = -Infinity;
  let lastRateText = "";
  let lastEtaText = "";

  return {
    format(doneBytes: number, totalBytes: number, force = false): string {
      const now = nowFn();
      const elapsedSec = (now - startMs) / 1000;
      const deltaBytes = Math.max(0, doneBytes - initialDoneBytes);
      if (
        elapsedSec >= 0.5 &&
        deltaBytes > 0 &&
        (force || now - lastUpdateMs >= THROUGHPUT_INTERVAL_MS)
      ) {
        const bytesPerSec = deltaBytes / elapsedSec;
        const mbps = bytesPerSec / (1024 * 1024);
        lastRateText = `${mbps.toFixed(1)} MB/s`;
        const remainingBytes = Math.max(0, totalBytes - doneBytes);
        lastEtaText =
          remainingBytes > 0 ? formatEta(remainingBytes / bytesPerSec) : "";
        lastUpdateMs = now;
      }
      if (totalBytes > 0 && doneBytes >= totalBytes) {
        lastEtaText = "";
      }
      const pct =
        totalBytes > 0
          ? Math.min(100, Math.round((doneBytes / totalBytes) * 100))
          : 100;
      const metrics: string[] = [`${pct}%`];
      if (lastRateText) {
        metrics.push(lastRateText);
      }
      if (lastEtaText) {
        metrics.push(lastEtaText);
      }
      return `${formatBytes(doneBytes)} / ${formatBytes(totalBytes)} (${metrics.join(", ")})`;
    },
  };
}

const copyFeedbackTimers = new WeakMap<
  HTMLButtonElement,
  ReturnType<typeof setTimeout>
>();

async function copyWithFeedback(
  text: string,
  btn: HTMLButtonElement,
  fallbackInput?: HTMLInputElement | HTMLTextAreaElement
): Promise<void> {
  const originalI18nKey = btn.dataset.i18n;
  let copied = false;
  try {
    await navigator.clipboard.writeText(text);
    copied = true;
  } catch {
    if (fallbackInput) {
      fallbackInput.focus();
      fallbackInput.select();
    }
  }
  if (copied) {
    const prevTimer = copyFeedbackTimers.get(btn);
    if (prevTimer !== undefined) {
      clearTimeout(prevTimer);
    }
    btn.classList.add("btn--copied");
    btn.textContent = t("send.success.copied");
    const timer = setTimeout(() => {
      copyFeedbackTimers.delete(btn);
      btn.classList.remove("btn--copied");
      if (originalI18nKey) {
        btn.textContent = t(originalI18nKey as Parameters<typeof t>[0]);
      } else {
        btn.textContent = t("send.success.copy");
      }
    }, COPY_FEEDBACK_MS);
    copyFeedbackTimers.set(btn, timer);
  }
}

export function parseFragment(
  pathname: string,
  hash: string
): ReceiveParseResult {
  return parseReceiveLocation(pathname, hash);
}

export function showError(title: string, detail: string, code?: string): void {
  const resultSuccess = byId<HTMLElement>("result-success");
  const resultError = byId<HTMLElement>("result-error");
  const errorTitle = byId<HTMLElement>("result-error-title");
  const errorDetail = byId<HTMLElement>("result-error-detail");
  const errorCode = document.getElementById("result-error-code");

  hide(resultSuccess);
  errorTitle.textContent = title;
  renderTextWithAccentHash(errorDetail, detail);
  if (errorCode) {
    if (code) {
      errorCode.textContent = code;
      show(errorCode);
    } else {
      errorCode.textContent = "";
      hide(errorCode);
    }
  }
  show(resultError);
}

export function showSuccess(message: string, sha256Hex: string): void {
  const resultSuccess = byId<HTMLElement>("result-success");
  const resultError = byId<HTMLElement>("result-error");
  const successTitle = byId<HTMLElement>("result-success-title");
  const hashEl = byId<HTMLElement>("result-hash");

  hide(resultError);
  successTitle.textContent = message;
  hashEl.textContent = sha256Hex;
  show(resultSuccess);
}

const POW_WORKER_TIMEOUT_MS = 120_000;
const MAX_POW_DIFFICULTY = 28;

function solvePowInWorker(
  nonce: string,
  difficulty: number,
  signal?: AbortSignal
): Promise<number> {
  if (
    !Number.isInteger(difficulty) ||
    difficulty < 0 ||
    difficulty > MAX_POW_DIFFICULTY
  ) {
    return Promise.reject(
      new Error(
        `Invalid PoW difficulty (must be integer 0..=${MAX_POW_DIFFICULTY})`
      )
    );
  }
  return new Promise<number>((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException("Aborted", "AbortError"));
      return;
    }
    const worker = new Worker("/assets/pow-worker.js", { type: "module" });
    let timeoutId: ReturnType<typeof setTimeout> | null = null;
    const cleanup = () => {
      if (timeoutId !== null) {
        clearTimeout(timeoutId);
        timeoutId = null;
      }
      signal?.removeEventListener("abort", onAbort);
      worker.terminate();
    };
    const onAbort = () => {
      cleanup();
      reject(new DOMException("Aborted", "AbortError"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });

    timeoutId = setTimeout(() => {
      cleanup();
      reject(new Error("PoW solving timed out"));
    }, POW_WORKER_TIMEOUT_MS);

    worker.onmessage = (
      ev: MessageEvent<{ ok: boolean; counter?: number; error?: string }>
    ) => {
      cleanup();
      if (ev.data.ok && typeof ev.data.counter === "number") {
        resolve(ev.data.counter);
      } else {
        reject(new Error(ev.data.error ?? "PoW worker failed"));
      }
    };
    worker.onerror = () => {
      cleanup();
      reject(new Error("PoW worker failed"));
    };
    worker.postMessage({ nonce, difficulty });
  });
}

function wrapDekInWorker(
  password: string,
  dek: Uint8Array,
  signal?: AbortSignal
): Promise<{ salt: Uint8Array; wrapped: Uint8Array }> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException("Aborted", "AbortError"));
      return;
    }
    const worker = new Worker("/assets/kdf-worker.js", { type: "module" });
    const cleanup = () => {
      signal?.removeEventListener("abort", onAbort);
      worker.terminate();
    };
    const onAbort = () => {
      cleanup();
      reject(new DOMException("Aborted", "AbortError"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });

    worker.onmessage = (
      ev: MessageEvent<{
        ok: boolean;
        salt?: Uint8Array;
        wrapped?: Uint8Array;
        error?: string;
      }>
    ) => {
      cleanup();
      if (
        ev.data.ok &&
        ev.data.salt instanceof Uint8Array &&
        ev.data.wrapped instanceof Uint8Array
      ) {
        resolve({ salt: ev.data.salt, wrapped: ev.data.wrapped });
      } else {
        reject(new Error(ev.data.error ?? "Password wrapping failed"));
      }
    };
    worker.onerror = () => {
      cleanup();
      reject(new Error("Password wrapping failed"));
    };
    worker.postMessage({ op: "wrap", password, dek });
  });
}

function unwrapDekInWorker(
  password: string,
  salt: Uint8Array,
  wrapped: Uint8Array,
  signal?: AbortSignal
): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException("Aborted", "AbortError"));
      return;
    }
    const worker = new Worker("/assets/kdf-worker.js", { type: "module" });
    const cleanup = () => {
      signal?.removeEventListener("abort", onAbort);
      worker.terminate();
    };
    const onAbort = () => {
      cleanup();
      reject(new DOMException("Aborted", "AbortError"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });

    worker.onmessage = (
      ev: MessageEvent<{ ok: boolean; dek?: Uint8Array; error?: string }>
    ) => {
      cleanup();
      if (ev.data.ok && ev.data.dek instanceof Uint8Array) {
        resolve(ev.data.dek);
      } else {
        reject(new Error("Invalid password or corrupted link"));
      }
    };
    worker.onerror = () => {
      cleanup();
      reject(new Error("Invalid password or corrupted link"));
    };
    worker.postMessage({ op: "unwrap", password, salt, wrapped });
  });
}

export interface UnverifiedLicensePayload {
  v: number;
  id: string;
  tier: string;
  max_ttl_secs: number;
  max_drop_bytes: number;
  max_uses: number;
  not_before: string;
  expires_at: string;
}

/**
 * Unverified client-side parse of a license blob (`ndl1.<payload_b64>.<sig_b64>`)
 * used only for upload size pre-checks. The relay performs authoritative Ed25519
 * signature verification.
 */
export function parseLicensePayloadUnverified(
  blob: string
): UnverifiedLicensePayload | null {
  const trimmed = blob.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 3 || parts[0] !== "ndl1") {
    return null;
  }
  const payloadB64 = parts[1];
  const sigB64 = parts[2];
  if (!payloadB64 || !sigB64 || payloadB64.includes("=") || sigB64.includes("=")) {
    return null;
  }
  try {
    const std = payloadB64.replace(/-/g, "+").replace(/_/g, "/");
    const pad = "=".repeat((4 - (std.length % 4)) % 4);
    const bin = atob(std + pad);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    const json = JSON.parse(new TextDecoder().decode(bytes)) as Partial<UnverifiedLicensePayload>;
    if (
      json.v !== 1 ||
      typeof json.id !== "string" ||
      typeof json.tier !== "string" ||
      typeof json.max_ttl_secs !== "number" ||
      typeof json.max_drop_bytes !== "number" ||
      json.max_uses !== 1 ||
      typeof json.not_before !== "string" ||
      typeof json.expires_at !== "string"
    ) {
      return null;
    }
    return json as UnverifiedLicensePayload;
  } catch {
    return null;
  }
}

async function createDropWithPow(
  client: RelayClient,
  totalWireBytes: number,
  onStatus: (msg: string) => void,
  signal: AbortSignal,
  opts?: {
    ttlSecs?: number;
    license?: string;
    licenseMaxDropBytes?: number;
    credits?: string[];
    epochCert?: string;
  }
): Promise<{ dropId: string; maxBatchChunks: number; expiresAt: string | null }> {
  for (let powAttempt = 0; powAttempt < 2; powAttempt++) {
    onStatus(t("progress.pow_request"));
    const challenge = await client.requestPowChallenge(onStatus, signal);
    if (opts?.license) {
      if (
        typeof opts.licenseMaxDropBytes === "number" &&
        opts.licenseMaxDropBytes > 0 &&
        totalWireBytes > opts.licenseMaxDropBytes
      ) {
        throw new RelayHttpError(
          413,
          "DROP_TOO_LARGE",
          `File too large (${totalWireBytes} > ${opts.licenseMaxDropBytes} bytes). Your license limit is ${opts.licenseMaxDropBytes} bytes.`
        );
      }
    } else if (opts?.credits && opts.credits.length > 0) {
      // Free cap bypassed in credits mode (already validated against maxGibForDrop).
    } else if (
      typeof challenge.max_drop_bytes === "number" &&
      challenge.max_drop_bytes > 0 &&
      totalWireBytes > challenge.max_drop_bytes
    ) {
      throw new RelayHttpError(
        413,
        "DROP_TOO_LARGE",
        `File too large (${totalWireBytes} > ${challenge.max_drop_bytes} bytes). The relay limit is ${challenge.max_drop_bytes}. Ask the operator to raise NULLDROP_MAX_DROP_BYTES or use a different relay.`
      );
    }
    onStatus(t("progress.pow_solving", { n: challenge.difficulty }));
    const counter = await solvePowInWorker(
      challenge.nonce,
      challenge.difficulty,
      signal
    );
    try {
      onStatus(t("progress.creating_drop"));
      const created = await client.createDrop(
        challenge.nonce,
        counter,
        onStatus,
        signal,
        opts
          ? {
              ttlSecs: opts.ttlSecs,
              license: opts.license,
              credits: opts.credits,
              epochCert: opts.epochCert,
            }
          : undefined
      );
      if (!DROP_ID_RE.test(created.drop_id)) {
        throw new RelayHttpError(
          502,
          "INVALID_DROP_ID",
          "Relay returned an invalid drop ID."
        );
      }
      return {
        dropId: created.drop_id,
        maxBatchChunks:
          typeof created.max_batch_chunks === "number" &&
          created.max_batch_chunks >= 1
            ? created.max_batch_chunks
            : 1,
        expiresAt: created.expires_at ?? null,
      };
    } catch (err) {
      const isPowErr =
        err instanceof RelayHttpError &&
        (err.code === "POW_EXPIRED" || err.code === "POW_INVALID");
      if (isPowErr && powAttempt === 0) {
        onStatus(t("progress.pow_retrying"));
        continue;
      }
      throw err;
    }
  }
  throw new RelayHttpError(400, "POW_EXPIRED", "Proof-of-work failed");
}

function setActiveTab(mode: "send" | "receive" | "admin"): void {
  const tabSend = byId<HTMLButtonElement>("tab-send");
  const tabReceive = byId<HTMLButtonElement>("tab-receive");
  const tabAdmin = document.getElementById("tab-admin") as HTMLButtonElement | null;
  const isSend = mode === "send";
  const isReceive = mode === "receive";
  const isAdmin = mode === "admin";

  const applyTabState = (el: HTMLButtonElement, active: boolean) => {
    el.classList.toggle("tab--active", active);
    el.setAttribute("aria-pressed", String(active));
    if (active) {
      el.setAttribute("aria-current", "page");
    } else if (typeof el.removeAttribute === "function") {
      el.removeAttribute("aria-current");
    }
  };

  applyTabState(tabSend, isSend);
  applyTabState(tabReceive, isReceive);
  if (tabAdmin) {
    applyTabState(tabAdmin, isAdmin);
  }
}

export interface CreditUploadSession {
  getTokens: () => string[];
  getEpochCerts: () => Record<string, string>;
  pinnedKids: Set<string>;
  onCreditsSpent: (used: string[]) => void;
  onCreditUsedError: (used: string[]) => void;
}

export interface PausedUploadState {
  files: File[];
  totalPlaintextBytes: number;
  sealer: AsyncStreamSealer;
  dropId: string;
  shareUrl: string;
  omitFilename: boolean;
  maxBatchChunks: number;
  fileOffset: number;
  chunkIndex: number;
  ackedWireBytes: number;
  totalWireBytes: number;
  expiresAt: string | null;
  activePassword: string | undefined;
  creditsMode?: boolean;
  creditUnitBytes?: number;
  ttlMultiplier?: number;
  creditsAttached?: number;
  currentMaxDropBytes?: number;
  inFlightCredits?: string[];
  inFlightEpochCert?: string;
  inFlightUnpinnedKid?: string;
  creditSession?: CreditUploadSession;
  pendingSingle?: {
    index: number;
    wireChunk: Uint8Array;
    isFinal: boolean;
  };
  pendingBatch?: {
    start: number;
    count: number;
    batchBody: Uint8Array;
    batchWireBytes: number;
    isFinal: boolean;
  };
}

export type SendFileOutcome =
  | {
      kind: "completed";
      shareUrl: string;
      qrSvg: string;
      expiresAt: string | null;
    }
  | {
      kind: "paused";
      state: PausedUploadState;
    }
  | {
      kind: "credit_used";
      state: PausedUploadState;
      failedCredits: string[];
    };

async function ensureCreditCapacityForChunk(
  client: RelayClient,
  state: PausedUploadState,
  projectedWireBytes: number,
  progressLabel: HTMLElement,
  signal: AbortSignal,
  allowPause: boolean
): Promise<
  | { ok: true }
  | { ok: false; outcome: SendFileOutcome }
> {
  if (!state.creditsMode || !state.creditSession) {
    return { ok: true };
  }
  const session = state.creditSession;
  const unitBytes = state.creditUnitBytes ?? CREDIT_UNIT_BYTES;
  const ttlMult = state.ttlMultiplier ?? 1;

  if (state.inFlightCredits && state.inFlightCredits.length > 0) {
    const replayCredits = state.inFlightCredits;
    const replayCert = state.inFlightEpochCert;
    const replayKid = state.inFlightUnpinnedKid;
    try {
      const res = await client.attachDropCredits(
        state.dropId,
        replayCredits,
        replayCert,
        (msg) => {
          progressLabel.textContent = msg;
        },
        signal
      );
      session.onCreditsSpent(replayCredits);
      state.creditsAttached = res.credits_attached;
      state.currentMaxDropBytes = res.max_drop_bytes;
      if (replayKid) {
        session.pinnedKids.add(replayKid);
      }
      state.inFlightCredits = undefined;
      state.inFlightEpochCert = undefined;
      state.inFlightUnpinnedKid = undefined;
    } catch (err) {
      if (allowPause && isPausableUploadError(err)) {
        return { ok: false, outcome: { kind: "paused", state } };
      }
      state.inFlightCredits = undefined;
      state.inFlightEpochCert = undefined;
      state.inFlightUnpinnedKid = undefined;
      if (err instanceof RelayHttpError && err.code === "CREDIT_USED") {
        session.onCreditUsedError(replayCredits);
        return {
          ok: false,
          outcome: { kind: "credit_used", state, failedCredits: replayCredits },
        };
      }
      throw err;
    }
  }

  while (projectedWireBytes > (state.currentMaxDropBytes ?? 0)) {
    const coveredUnits =
      (state.currentMaxDropBytes ?? 0) > 0
        ? unitsForWireBytes(state.currentMaxDropBytes ?? 0, unitBytes)
        : 0;
    const neededUnits = unitsForWireBytes(projectedWireBytes, unitBytes);
    const currentCredits = state.creditsAttached ?? coveredUnits * ttlMult;
    const creditsNeeded = Math.max(1, neededUnits * ttlMult - currentCredits);
    const batches = selectCreditBatches(
      session.getTokens(),
      session.getEpochCerts(),
      session.pinnedKids,
      creditsNeeded
    );
    const batch = batches[0];
    state.inFlightCredits = batch.credits;
    state.inFlightEpochCert = batch.epochCert;
    state.inFlightUnpinnedKid = batch.unpinnedKid;

    try {
      const res = await client.attachDropCredits(
        state.dropId,
        batch.credits,
        batch.epochCert,
        (msg) => {
          progressLabel.textContent = msg;
        },
        signal
      );
      session.onCreditsSpent(batch.credits);
      state.creditsAttached = res.credits_attached;
      state.currentMaxDropBytes = res.max_drop_bytes;
      if (batch.unpinnedKid) {
        session.pinnedKids.add(batch.unpinnedKid);
      }
      state.inFlightCredits = undefined;
      state.inFlightEpochCert = undefined;
      state.inFlightUnpinnedKid = undefined;
    } catch (err) {
      if (allowPause && isPausableUploadError(err)) {
        return { ok: false, outcome: { kind: "paused", state } };
      }
      state.inFlightCredits = undefined;
      state.inFlightEpochCert = undefined;
      state.inFlightUnpinnedKid = undefined;
      if (err instanceof RelayHttpError && err.code === "CREDIT_USED") {
        session.onCreditUsedError(batch.credits);
        return {
          ok: false,
          outcome: { kind: "credit_used", state, failedCredits: batch.credits },
        };
      }
      throw err;
    }
  }

  return { ok: true };
}

async function runUploadChunks(
  client: RelayClient,
  state: PausedUploadState,
  signal: AbortSignal,
  allowPause: boolean,
  isResuming: boolean
): Promise<SendFileOutcome> {
  const progressFill = byId<HTMLElement>("upload-progress-fill");
  const progressLabel = byId<HTMLElement>("upload-progress-label");
  const tracker = createThroughputTracker(state.ackedWireBytes);
  setEngineBadge(
    document.getElementById("upload-engine-badge"),
    state.sealer.usingWebCrypto()
  );

  let keepSealerAlive = false;
  try {
    if (state.maxBatchChunks <= 1) {
      while (state.pendingSingle || !state.sealer.isDone()) {
        let index: number;
        let wireChunk: Uint8Array;
        let isFinal: boolean;
        let retriedFromPause = false;

        if (state.pendingSingle) {
          index = state.pendingSingle.index;
          wireChunk = state.pendingSingle.wireChunk;
          isFinal = state.pendingSingle.isFinal;
          retriedFromPause = isResuming;
        } else {
          index = state.chunkIndex;
          const need = state.sealer.nextPlaintextNeeded();
          isFinal = state.sealer.nextIsFinal();
          let sliceBytes: Uint8Array;
          if (need > 0) {
            sliceBytes = await readConcatSlice(
              state.files,
              state.fileOffset,
              need
            );
            state.fileOffset += need;
          } else {
            sliceBytes = new Uint8Array(0);
          }
          try {
            wireChunk = await state.sealer.sealNextChunk(sliceBytes);
          } finally {
            zeroize(sliceBytes);
          }
          state.pendingSingle = { index, wireChunk, isFinal };
        }

        const capCheck = await ensureCreditCapacityForChunk(
          client,
          state,
          state.ackedWireBytes + wireChunk.length,
          progressLabel,
          signal,
          allowPause
        );
        if (!capCheck.ok) {
          keepSealerAlive = true;
          return capCheck.outcome;
        }

        try {
          const putResp = await client.putChunk(
            state.dropId,
            index,
            wireChunk,
            isFinal,
            (msg) => {
              progressLabel.textContent = msg;
            },
            signal
          );
          if (putResp.expires_at) {
            state.expiresAt = putResp.expires_at;
          }
        } catch (err) {
          const isLostAckNonFinal =
            err instanceof RelayHttpError &&
            (err.retried === true || retriedFromPause) &&
            err.status === 409 &&
            err.code === "CHUNK_OUT_OF_ORDER" &&
            err.expectedIndex === index + 1;
          const isLostAckFinal =
            err instanceof RelayHttpError &&
            (err.retried === true || retriedFromPause) &&
            err.status === 409 &&
            err.code === "DROP_FINALIZED" &&
            isFinal;
          if (isLostAckFinal && err.expiresAt) {
            state.expiresAt = err.expiresAt;
          } else if (!isLostAckNonFinal && !isLostAckFinal) {
            if (allowPause && isPausableUploadError(err)) {
              keepSealerAlive = true;
              return { kind: "paused", state };
            }
            throw err;
          }
        }

        state.pendingSingle = undefined;
        state.ackedWireBytes += wireChunk.length;
        const pct =
          state.totalWireBytes > 0
            ? Math.min(
                100,
                Math.round((state.ackedWireBytes / state.totalWireBytes) * 100)
              )
            : 100;
        setProgress(
          progressFill,
          progressLabel,
          pct,
          tracker.format(state.ackedWireBytes, state.totalWireBytes, isFinal),
          isFinal
        );
        state.chunkIndex = index + 1;
      }
    } else {
      while (state.pendingBatch || !state.sealer.isDone()) {
        let startIdx: number;
        let count: number;
        let batchBody: Uint8Array;
        let batchWireBytes: number;
        let isFinal: boolean;
        let retriedFromPause = false;

        if (state.pendingBatch) {
          startIdx = state.pendingBatch.start;
          count = state.pendingBatch.count;
          batchBody = state.pendingBatch.batchBody;
          batchWireBytes = state.pendingBatch.batchWireBytes;
          isFinal = state.pendingBatch.isFinal;
          retriedFromPause = isResuming;
        } else {
          startIdx = state.chunkIndex;
          const sealedBatch = await state.sealer.sealBatchFromReader(
            state.maxBatchChunks,
            async (need) => {
              const slice = await readConcatSlice(
                state.files,
                state.fileOffset,
                need
              );
              state.fileOffset += need;
              return slice;
            }
          );
          const batchChunks = sealedBatch.chunks;
          isFinal = sealedBatch.isFinal;
          batchWireBytes = 0;
          for (const chunk of batchChunks) {
            batchWireBytes += chunk.length;
          }

          count = batchChunks.length;
          batchBody = new Uint8Array(batchWireBytes + count * 4);
          const view = new DataView(batchBody.buffer);
          let offset = 0;
          for (const chunk of batchChunks) {
            view.setUint32(offset, chunk.length, false);
            offset += 4;
            batchBody.set(chunk, offset);
            offset += chunk.length;
          }
          state.pendingBatch = {
            start: startIdx,
            count,
            batchBody,
            batchWireBytes,
            isFinal,
          };
        }

        const capCheck = await ensureCreditCapacityForChunk(
          client,
          state,
          state.ackedWireBytes + batchWireBytes,
          progressLabel,
          signal,
          allowPause
        );
        if (!capCheck.ok) {
          keepSealerAlive = true;
          return capCheck.outcome;
        }

        try {
          const putResp = await client.batchPutChunks(
            state.dropId,
            startIdx,
            count,
            batchBody,
            isFinal,
            (msg) => {
              progressLabel.textContent = msg;
            },
            signal
          );
          if (putResp.expires_at) {
            state.expiresAt = putResp.expires_at;
          }
        } catch (err) {
          const isLostAckNonFinal =
            err instanceof RelayHttpError &&
            (err.retried === true || retriedFromPause) &&
            err.status === 409 &&
            err.code === "CHUNK_OUT_OF_ORDER" &&
            err.expectedIndex === startIdx + count;
          const isLostAckFinal =
            err instanceof RelayHttpError &&
            (err.retried === true || retriedFromPause) &&
            err.status === 409 &&
            err.code === "DROP_FINALIZED" &&
            isFinal;
          if (isLostAckFinal && err.expiresAt) {
            state.expiresAt = err.expiresAt;
          } else if (!isLostAckNonFinal && !isLostAckFinal) {
            if (allowPause && isPausableUploadError(err)) {
              keepSealerAlive = true;
              return { kind: "paused", state };
            }
            throw err;
          }
        }

        state.pendingBatch = undefined;
        state.ackedWireBytes += batchWireBytes;
        const pct =
          state.totalWireBytes > 0
            ? Math.min(
                100,
                Math.round((state.ackedWireBytes / state.totalWireBytes) * 100)
              )
            : 100;
        setProgress(
          progressFill,
          progressLabel,
          pct,
          tracker.format(state.ackedWireBytes, state.totalWireBytes, isFinal),
          isFinal
        );
        state.chunkIndex = startIdx + count;
      }
    }

    const qr = QrCode.encodeText(state.shareUrl);
    const qrSvg = qr.toSvgString(4);
    return {
      kind: "completed",
      shareUrl: state.shareUrl,
      qrSvg,
      expiresAt: state.expiresAt,
    };
  } finally {
    if (!keepSealerAlive) {
      state.sealer.free();
    }
  }
}

export async function sendFiles(
  client: RelayClient,
  files: readonly File[],
  signal: AbortSignal,
  onActiveDropId: (dropId: string | null) => void,
  opts?: {
    ttlSecs?: number;
    license?: string;
    credits?: CreditUploadSession;
    capabilities?: Capabilities;
    password?: string;
    allowPause?: boolean;
    omitFilename?: boolean;
  }
): Promise<SendFileOutcome> {
  const progressFill = byId<HTMLElement>("upload-progress-fill");
  const progressLabel = byId<HTMLElement>("upload-progress-label");

  setProgress(progressFill, progressLabel, 0, t("progress.initializing"));
  setEngineBadge(document.getElementById("upload-engine-badge"), null);

  // Validate bundle metadata (unique sanitized names + <= 4 KiB) BEFORE PoW or drop creation.
  let metadataJson: string;
  let totalPlaintextBytes: number;
  if (files.length >= 2) {
    const built = buildBundleMetadataJson(files, Boolean(opts?.omitFilename));
    metadataJson = built.metadataJson;
    totalPlaintextBytes = built.totalSize;
  } else {
    const file = files[0];
    metadataJson = opts?.omitFilename
      ? ""
      : buildV2MetadataJson(file.name, file.type || undefined);
    totalPlaintextBytes = file.size;
  }

  let keyBytes: Uint8Array | null = null;
  let sealer: AsyncStreamSealer | null = null;
  let handedOffToRunner = false;

  try {
    await ensureWasm();
    keyBytes = generateFileKey();
    sealer = await AsyncStreamSealer.createV2(
      keyBytes,
      totalPlaintextBytes,
      metadataJson
    );
    setEngineBadge(
      document.getElementById("upload-engine-badge"),
      sealer.usingWebCrypto()
    );
    const totalWireBytes = sealer.totalWireBytes();

    const trimmedLicense = opts?.license?.trim() || undefined;
    const creditSession = !trimmedLicense ? opts?.credits : undefined;
    let licenseMaxDropBytes: number | undefined;
    let creditUnitBytes =
      opts?.capabilities?.credit_unit_bytes ?? CREDIT_UNIT_BYTES;
    let creditLongMult =
      opts?.capabilities?.credit_ttl_long_multiplier ??
      CREDIT_TTL_LONG_MULTIPLIER;
    let ttlMultiplier = 1;
    let initialMaxDropBytes: number | undefined;
    let initialCredits: string[] | undefined;
    let initialEpochCert: string | undefined;

    if (trimmedLicense) {
      const parsedLic = parseLicensePayloadUnverified(trimmedLicense);
      if (!parsedLic) {
        throw new RelayHttpError(
          403,
          "LICENSE_INVALID",
          "License code is invalid or malformed."
        );
      }
      licenseMaxDropBytes = parsedLic.max_drop_bytes;
    } else if (creditSession) {
      const maxCredits = opts?.capabilities?.max_credits_per_drop ?? 0;
      if (maxCredits > 0) {
        const maxGib = maxGibForDrop(maxCredits, creditLongMult);
        if (unitsForWireBytes(totalWireBytes, creditUnitBytes) > maxGib) {
          throw new RelayHttpError(
            413,
            "CREDIT_LIMIT_EXCEEDED",
            "Drop exceeds the relay's maximum credit size limit."
          );
        }
      }
      const tokens = creditSession.getTokens();
      const bal = checkSufficientBalance(
        tokens.length,
        totalWireBytes,
        opts?.ttlSecs,
        creditUnitBytes,
        creditLongMult
      );
      if (!bal.ok) {
        throw new RelayHttpError(
          402,
          "INSUFFICIENT_CREDITS",
          `Need ${bal.required} credit(s) for this drop, but only ${bal.available} loaded.`
        );
      }

      const relayEpochs = await client.getRelayCreditEpochs();
      for (const ep of relayEpochs.epochs) {
        creditSession.pinnedKids.add(ep.kid);
      }

      const epochCerts = creditSession.getEpochCerts();
      const usableCount = tokens.filter((tok) => {
        const kid = tok.split(".")[1] ?? "";
        return creditSession.pinnedKids.has(kid) || Boolean(epochCerts[kid]);
      }).length;
      if (usableCount < bal.required) {
        throw new RelayHttpError(
          400,
          "EPOCH_UNKNOWN",
          t("error.epoch_unknown_detail")
        );
      }

      ttlMultiplier = ttlMultiplierForSecs(opts?.ttlSecs, creditLongMult);
      let initialBatch;
      try {
        initialBatch = selectCreditBatches(
          tokens,
          epochCerts,
          creditSession.pinnedKids,
          ttlMultiplier,
          { singleRequest: true }
        )[0];
      } catch (err) {
        throw new RelayHttpError(
          400,
          "BAD_REQUEST",
          err instanceof Error ? err.message : t("send.credits.unpinned_conflict")
        );
      }
      initialCredits = initialBatch.credits;
      initialEpochCert = initialBatch.epochCert;
      if (initialBatch.unpinnedKid) {
        creditSession.pinnedKids.add(initialBatch.unpinnedKid);
      }
      initialMaxDropBytes = exactPurbWireV2(creditUnitBytes);
    } else if (
      opts?.capabilities &&
      opts.capabilities.max_drop_bytes > 0 &&
      totalWireBytes > opts.capabilities.max_drop_bytes
    ) {
      throw new RelayHttpError(
        413,
        "DROP_TOO_LARGE",
        `File too large (${totalWireBytes} > ${opts.capabilities.max_drop_bytes} bytes). The relay limit is ${opts.capabilities.max_drop_bytes}.`
      );
    }

    let createdDrop: { dropId: string; maxBatchChunks: number; expiresAt: string | null };
    try {
      createdDrop = await createDropWithPow(
        client,
        totalWireBytes,
        (msg) => {
          progressLabel.textContent = msg;
        },
        signal,
        {
          ttlSecs: opts?.ttlSecs,
          license: trimmedLicense,
          licenseMaxDropBytes,
          credits: initialCredits,
          epochCert: initialEpochCert,
        }
      );
    } catch (err) {
      if (
        creditSession &&
        initialCredits &&
        err instanceof RelayHttpError &&
        err.code === "CREDIT_USED"
      ) {
        creditSession.onCreditUsedError(initialCredits);
      }
      throw err;
    }
    if (creditSession && initialCredits) {
      creditSession.onCreditsSpent(initialCredits);
    }
    const { dropId, maxBatchChunks, expiresAt } = createdDrop;
    onActiveDropId(dropId);

    // v2 senders NEVER emit &n= in the URL fragment; filename lives inside AEAD metadata.
    let shareUrl: string;
    if (opts?.password && opts.password.length > 0) {
      progressLabel.textContent = t("progress.deriving_pw");
      const { salt, wrapped } = await wrapDekInWorker(
        opts.password,
        keyBytes,
        signal
      );
      shareUrl = buildProtectedShareUrl(
        location.origin,
        dropId,
        salt,
        wrapped,
        undefined
      );
      zeroize(salt);
      zeroize(wrapped);
    } else {
      shareUrl = buildShareUrl(location.origin, dropId, keyBytes, undefined);
    }
    // Zeroize JS key buffer immediately after WASM init & share URL construction.
    zeroize(keyBytes);
    keyBytes = null;

    const uploadState: PausedUploadState = {
      files: Array.from(files),
      totalPlaintextBytes,
      sealer,
      dropId,
      shareUrl,
      omitFilename: Boolean(opts?.omitFilename),
      maxBatchChunks,
      fileOffset: 0,
      chunkIndex: 0,
      ackedWireBytes: 0,
      totalWireBytes,
      expiresAt,
      activePassword: opts?.password,
      creditsMode: Boolean(creditSession),
      creditUnitBytes,
      ttlMultiplier,
      creditsAttached: initialCredits?.length ?? 0,
      currentMaxDropBytes: initialMaxDropBytes,
      creditSession,
    };
    handedOffToRunner = true;

    const outcome = await runUploadChunks(
      client,
      uploadState,
      signal,
      opts?.allowPause ?? false,
      false
    );
    if (outcome.kind === "completed") {
      onActiveDropId(null);
    }
    return outcome;
  } finally {
    if (keyBytes) {
      zeroize(keyBytes);
    }
    if (sealer && !handedOffToRunner) {
      sealer.free();
    }
  }
}

export async function sendFile(
  client: RelayClient,
  file: File,
  signal: AbortSignal,
  onActiveDropId: (dropId: string | null) => void,
  opts?: {
    ttlSecs?: number;
    license?: string;
    credits?: CreditUploadSession;
    capabilities?: Capabilities;
    password?: string;
    allowPause?: boolean;
    omitFilename?: boolean;
  }
): Promise<SendFileOutcome> {
  return sendFiles(client, [file], signal, onActiveDropId, opts);
}

export async function receiveFile(
  client: RelayClient,
  dropId: string,
  initialKey: Uint8Array,
  chosenFilenameRaw: string,
  onTextPreview?: (text: string) => void,
  opts?: {
    hasFragmentFilename?: boolean;
    userEditedFilename?: boolean;
    onBundleReady?: (files: DecryptedBundleFile[]) => void;
  }
): Promise<"completed" | "cancelled"> {
  const receiveWarning = byId<HTMLElement>("receive-warning");
  const progressWrap = byId<HTMLElement>("download-progress");
  const progressFill = byId<HTMLElement>("download-progress-fill");
  const progressLabel = byId<HTMLElement>("download-progress-label");

  let chosenName =
    sanitizeFilename(chosenFilenameRaw) ?? defaultFilename(dropId);

  let keyBytes: Uint8Array | null = initialKey;
  let opener: AsyncStreamOpener | null = null;
  let sha: Sha256Stream | null = null;
  let writable: FsaWritableStream | null = null;
  const plaintextParts: Uint8Array[] = [];
  const bundleChunks: Uint8Array[] = [];
  const previewChunks: Uint8Array[] = [];

  try {
    // Only use File System Access API for v1 links carrying &n= (where the
    // filename is known before claiming). For v2 links (no &n=), filename is
    // encrypted inside chunk 0 so we use Blob download instead.
    const fsaWindow = window as WindowWithFsa;
    if (
      opts?.hasFragmentFilename !== false &&
      typeof fsaWindow.showSaveFilePicker === "function"
    ) {
      try {
        const handle = await fsaWindow.showSaveFilePicker({
          suggestedName: chosenName,
        });
        writable = await handle.createWritable();
      } catch (pickerErr) {
        if (
          pickerErr instanceof DOMException &&
          pickerErr.name === "AbortError"
        ) {
          keyBytes = null;
          hide(progressWrap);
          return "cancelled";
        }
        writable = null;
      }
    }

    show(progressWrap);
    setProgress(progressFill, progressLabel, 0, t("progress.claiming"));
    setEngineBadge(document.getElementById("download-engine-badge"), null);

    await ensureWasm();

    const claimed = await client.claimDrop(dropId, (msg) => {
      progressLabel.textContent = msg;
    });
    show(receiveWarning);

    let deadlineMs = Date.parse(claimed.expires_at);
    const chunkCount = claimed.chunk_count;
    const totalCipherBytes = claimed.total_ciphertext_bytes;
    if (chunkCount < 1) {
      throw new Error("Decryption failed: invalid key or corrupted file.");
    }

    if (!writable) {
      const estimatedPlaintext = Math.max(
        0,
        totalCipherBytes - 16 * chunkCount - HEADER_LEN
      );
      if (estimatedPlaintext > LARGE_FILE_FALLBACK_WARN_BYTES) {
        receiveWarning.textContent = t("receive.warning.large_file");
        show(receiveWarning);
      }
    }

    const tracker = createThroughputTracker();
    let bundleManifest: BundleManifest | null = null;
    let bundleTotalBytes = 0;
    let previewBytes = 0;
    let previewOverflow = false;
    let receivedCipherBytes = 0;
    sha = new Sha256Stream();
    const maxBatchChunks =
      typeof claimed.max_batch_chunks === "number" &&
      claimed.max_batch_chunks > 1
        ? claimed.max_batch_chunks
        : 1;

    const emitPlaintext = async (pt: Uint8Array): Promise<void> => {
      if (pt.length === 0) {
        return;
      }
      sha!.update(pt);
      if (bundleManifest) {
        bundleChunks.push(new Uint8Array(pt));
        bundleTotalBytes += pt.length;
        zeroize(pt);
      } else {
        if (!previewOverflow) {
          if (previewBytes + pt.length < TEXT_PREVIEW_MAX_BYTES) {
            previewChunks.push(new Uint8Array(pt));
            previewBytes += pt.length;
          } else {
            previewOverflow = true;
            for (const c of previewChunks) {
              zeroize(c);
            }
            previewChunks.length = 0;
          }
        }
        if (writable) {
          await writable.write(new Uint8Array(pt));
          zeroize(pt);
        } else {
          plaintextParts.push(new Uint8Array(pt));
          zeroize(pt);
        }
      }
    };

    const handleChunk0Metadata = async (
      activeOpener: AsyncStreamOpener
    ): Promise<void> => {
      if (activeOpener.wireVersion() === 2) {
        const parsedMeta = parseV2Metadata(
          activeOpener.metadataJson(),
          activeOpener.declaredLen()
        );
        if (parsedMeta.kind === "bundle") {
          bundleManifest = parsedMeta.manifest;
          if (writable) {
            try {
              await writable.abort();
            } catch {
              // Ignore abort cleanup error
            }
            writable = null;
          }
        } else if (
          parsedMeta.kind === "single" &&
          parsedMeta.filename &&
          !opts?.userEditedFilename
        ) {
          chosenName = parsedMeta.filename;
        }
      }
    };

    const processReceivedChunk = async (
      idx: number,
      rawChunk: Uint8Array,
      currentOpener: AsyncStreamOpener | null
    ): Promise<AsyncStreamOpener> => {
      receivedCipherBytes += rawChunk.length;
      let frame: Uint8Array;
      let nextOpener = currentOpener;
      if (idx === 0) {
        if (rawChunk.length < HEADER_LEN) {
          throw new Error("Decryption failed: invalid key or corrupted file.");
        }
        const preamble = rawChunk.subarray(0, HEADER_LEN);
        frame = rawChunk.subarray(HEADER_LEN);
        const activeKey = keyBytes;
        keyBytes = null;
        if (!activeKey) {
          throw new Error("Decryption failed: invalid key or corrupted file.");
        }
        try {
          nextOpener = await AsyncStreamOpener.create(activeKey, preamble);
          setEngineBadge(
            document.getElementById("download-engine-badge"),
            nextOpener.usingWebCrypto()
          );
        } finally {
          // Zeroize JS key buffer immediately after AsyncStreamOpener init.
          zeroize(activeKey);
        }
      } else {
        frame = rawChunk;
      }

      if (!nextOpener) {
        throw new Error("Decryption failed: invalid key or corrupted file.");
      }

      const isFinal = idx + 1 === chunkCount;
      const pt = await nextOpener.openChunk(idx, frame, isFinal);
      if (idx === 0) {
        await handleChunk0Metadata(nextOpener);
      }
      await emitPlaintext(pt);
      return nextOpener;
    };

    if (maxBatchChunks <= 1) {
      for (let i = 0; i < chunkCount; i++) {
        const chunkResp = await client.getChunk(dropId, i, deadlineMs, (msg) => {
          progressLabel.textContent = msg;
        });
        if (chunkResp.expiresAtMs !== null) {
          deadlineMs = chunkResp.expiresAtMs;
        }
        opener = await processReceivedChunk(i, chunkResp.bytes, opener);

        const isFinal = i + 1 === chunkCount;
        const pct =
          totalCipherBytes > 0
            ? Math.min(
                100,
                Math.round((receivedCipherBytes / totalCipherBytes) * 100)
              )
            : 100;
        setProgress(
          progressFill,
          progressLabel,
          pct,
          tracker.format(receivedCipherBytes, totalCipherBytes, isFinal),
          isFinal
        );
      }
    } else {
      for (let start = 0; start < chunkCount; ) {
        const count = Math.min(maxBatchChunks, chunkCount - start);
        const batchResp = await client.batchGetChunks(
          dropId,
          start,
          count,
          deadlineMs,
          (msg) => {
            progressLabel.textContent = msg;
          }
        );
        if (batchResp.expiresAtMs !== null) {
          deadlineMs = batchResp.expiresAtMs;
        }
        const rawBody = batchResp.bytes;
        const view = new DataView(
          rawBody.buffer,
          rawBody.byteOffset,
          rawBody.byteLength
        );
        let cursor = 0;
        const frames: Uint8Array[] = [];
        const finalFlags: boolean[] = [];
        for (let k = 0; k < count; k++) {
          if (rawBody.byteLength - cursor < 4) {
            throw new Error("Decryption failed: invalid key or corrupted file.");
          }
          const chunkLen = view.getUint32(cursor, false);
          cursor += 4;
          if (chunkLen === 0 || rawBody.byteLength - cursor < chunkLen) {
            throw new Error("Decryption failed: invalid key or corrupted file.");
          }
          const rawChunk = rawBody.subarray(cursor, cursor + chunkLen);
          cursor += chunkLen;
          receivedCipherBytes += rawChunk.length;
          const idx = start + k;
          if (idx === 0) {
            if (rawChunk.length < HEADER_LEN) {
              throw new Error(
                "Decryption failed: invalid key or corrupted file."
              );
            }
            const preamble = rawChunk.subarray(0, HEADER_LEN);
            const activeKey = keyBytes;
            keyBytes = null;
            if (!activeKey) {
              throw new Error(
                "Decryption failed: invalid key or corrupted file."
              );
            }
            try {
              opener = await AsyncStreamOpener.create(activeKey, preamble);
              setEngineBadge(
                document.getElementById("download-engine-badge"),
                opener.usingWebCrypto()
              );
            } finally {
              zeroize(activeKey);
            }
            frames.push(rawChunk.subarray(HEADER_LEN));
          } else {
            frames.push(rawChunk);
          }
          finalFlags.push(idx + 1 === chunkCount);
        }
        if (cursor !== rawBody.byteLength) {
          throw new Error("Decryption failed: invalid key or corrupted file.");
        }
        if (!opener) {
          throw new Error("Decryption failed: invalid key or corrupted file.");
        }

        const plaintexts = await opener.openBatch(start, frames, finalFlags);
        if (start === 0) {
          await handleChunk0Metadata(opener);
        }
        for (const pt of plaintexts) {
          await emitPlaintext(pt);
        }

        start += count;
        const isFinal = start >= chunkCount;
        const pct =
          totalCipherBytes > 0
            ? Math.min(
                100,
                Math.round((receivedCipherBytes / totalCipherBytes) * 100)
              )
            : 100;
        setProgress(
          progressFill,
          progressLabel,
          pct,
          tracker.format(receivedCipherBytes, totalCipherBytes, isFinal),
          isFinal
        );
      }
    }

    if (!opener || !opener.isDone()) {
      throw new Error("Decryption failed: invalid key or corrupted file.");
    }

    const sha256Hex = sha.finalizeHex();
    sha = null;

    if (bundleManifest) {
      const declared = opener.declaredLen();
      if (declared === undefined || bundleTotalBytes !== declared) {
        throw new BundleValidationError(
          "invalid_manifest",
          t("error.bundle_invalid_manifest"),
          t("error.bundle_invalid_manifest_detail")
        );
      }
      const decryptedFiles = sliceBundleBlobs(bundleChunks, bundleManifest);
      for (const c of bundleChunks) {
        c.fill(0);
      }
      bundleChunks.length = 0;

      let deleteStatus = 0;
      try {
        deleteStatus = await client.deleteDrop(dropId);
      } catch {
        deleteStatus = 0;
      }

      hide(receiveWarning);
      if (deleteStatus === 200 || deleteStatus === 404) {
        showSuccess(
          t("receive.success.bundle_ready", { count: decryptedFiles.length }),
          sha256Hex
        );
      } else {
        showSuccess(
          t("receive.success.bundle_ready_unconfirmed", {
            count: decryptedFiles.length,
            ts: claimed.expires_at,
          }),
          sha256Hex
        );
      }
      opts?.onBundleReady?.(decryptedFiles);
    } else {
      // Only finalize file output after final chunk AEAD + length-prefix check succeed.
      if (writable) {
        await writable.close();
        writable = null;
      } else {
        const blob = new Blob(plaintextParts as BlobPart[], {
          type: "application/octet-stream",
        });
        for (const part of plaintextParts) {
          zeroize(part);
        }
        plaintextParts.length = 0;
        const objectUrl = URL.createObjectURL(blob);

        const a = document.createElement("a");
        a.href = objectUrl;
        a.download = chosenName;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
      }

      // Delete drop after save
      let deleteStatus = 0;
      try {
        deleteStatus = await client.deleteDrop(dropId);
      } catch {
        deleteStatus = 0;
      }

      hide(receiveWarning);
      if (deleteStatus === 200 || deleteStatus === 404) {
        showSuccess(t("receive.success.saved"), sha256Hex);
      } else {
        showSuccess(
          t("receive.success.saved_unconfirmed", { ts: claimed.expires_at }),
          sha256Hex
        );
      }

      if (onTextPreview && !previewOverflow) {
        const merged = new Uint8Array(previewBytes);
        try {
          let off = 0;
          for (const c of previewChunks) {
            merged.set(c, off);
            off += c.length;
          }
          for (const c of previewChunks) {
            zeroize(c);
          }
          previewChunks.length = 0;
          const decoded = decodeTextPreview(merged);
          if (decoded !== null) {
            onTextPreview(decoded);
          }
        } finally {
          zeroize(merged);
        }
      }
    }
  } catch (err) {
    if (writable) {
      try {
        await writable.abort();
      } catch {
        // Ignore abort cleanup error
      }
      writable = null;
    }
    hide(receiveWarning);
    if (err instanceof BundleValidationError) {
      showError(err.title, err.detail, err.code);
    } else {
      const ux = mapErrorToUx(err, "receive");
      showError(ux.title, ux.detail, ux.code);
    }
  } finally {
    for (const part of plaintextParts) {
      zeroize(part);
    }
    plaintextParts.length = 0;
    for (const c of bundleChunks) {
      zeroize(c);
    }
    bundleChunks.length = 0;
    for (const c of previewChunks) {
      zeroize(c);
    }
    previewChunks.length = 0;
    if (sha) {
      sha.free();
      sha = null;
    }
    if (keyBytes) {
      zeroize(keyBytes);
      keyBytes = null;
    }
    if (opener) {
      opener.free();
    }
  }
  return "completed";
}

function initSendView(
  client: RelayClient,
  initialBuyClaim: BuyClaimFragment | null = null
): void {
  const sendView = byId<HTMLElement>("send-view");
  const receiveInfoView = byId<HTMLElement>("receive-info-view");
  const receiveView = document.getElementById("receive-view");
  const adminView = document.getElementById("admin-view");
  const tabSend = byId<HTMLButtonElement>("tab-send");
  const tabReceive = byId<HTMLButtonElement>("tab-receive");
  const tabAdmin = document.getElementById("tab-admin") as HTMLButtonElement | null;
  const backToSendBtn = byId<HTMLButtonElement>("back-to-send-btn");
  const windowDropOverlay = document.getElementById("window-drop-overlay");
  const receiveLinkForm = document.getElementById(
    "receive-link-form"
  ) as HTMLFormElement | null;
  const receiveLinkInput = document.getElementById(
    "receive-link-input"
  ) as HTMLInputElement | null;
  const receiveLinkError = document.getElementById("receive-link-error");

  const modeFileBtn = document.getElementById(
    "mode-file"
  ) as HTMLButtonElement | null;
  const modeTextBtn = document.getElementById(
    "mode-text"
  ) as HTMLButtonElement | null;
  const textModeSection = document.getElementById("text-mode-section");
  const secretTextarea = document.getElementById(
    "secret-textarea"
  ) as HTMLTextAreaElement | null;
  const textCounterEl = document.getElementById("text-counter");
  const textNameInput = document.getElementById(
    "text-name-input"
  ) as HTMLInputElement | null;
  const dicewareGenerateBtn = document.getElementById(
    "diceware-generate-btn"
  ) as HTMLButtonElement | null;
  const dicewareOutput = document.getElementById("diceware-output");
  const dicewarePassphraseEl = document.getElementById("diceware-passphrase");
  const dicewareCopyBtn = document.getElementById(
    "diceware-copy-btn"
  ) as HTMLButtonElement | null;
  const dicewareEntropyEl = document.getElementById("diceware-entropy");

  const dropZone = byId<HTMLElement>("drop-zone");
  const fileInput = byId<HTMLInputElement>("file-input");
  const fileChip = byId<HTMLElement>("file-chip");
  const fileChipName = byId<HTMLElement>("file-chip-name");
  const fileChipSize = byId<HTMLElement>("file-chip-size");
  const fileRemoveBtn = byId<HTMLButtonElement>("file-remove-btn");
  const fileListEl = document.getElementById("file-list");
  const multiFileNoticeEl = document.getElementById("send-multifile-notice");

  const sendBtn = byId<HTMLButtonElement>("send-btn");
  const cancelBtn = byId<HTMLButtonElement>("cancel-btn");
  const sendPasswordInput = document.getElementById(
    "send-password"
  ) as HTMLInputElement | null;
  const sendPasswordToggle = document.getElementById(
    "send-password-toggle"
  ) as HTMLButtonElement | null;
  const omitFilenameCheckbox = document.getElementById(
    "omit-filename-checkbox"
  ) as HTMLInputElement | null;
  const sendPasswordWarning = document.getElementById("send-password-warning");
  const sendCopyPasswordBtn = document.getElementById(
    "send-copy-password-btn"
  ) as HTMLButtonElement | null;
  const multiPasswordWarning = document.getElementById(
    "upload-result-list-password-warning"
  );
  const multiCopyPasswordBtn = document.getElementById(
    "upload-result-list-copy-password-btn"
  ) as HTMLButtonElement | null;
  const sendWarning = byId<HTMLElement>("upload-keep-open-warning");
  const progressWrap = byId<HTMLElement>("upload-progress");
  const progressLabel = byId<HTMLElement>("upload-progress-label");
  const pauseBanner = document.getElementById("upload-pause-banner");
  const resumeBtn = document.getElementById(
    "upload-resume-btn"
  ) as HTMLButtonElement | null;
  const pauseCancelBtn = document.getElementById(
    "upload-pause-cancel-btn"
  ) as HTMLButtonElement | null;
  const uploadResult = byId<HTMLElement>("upload-result");
  const uploadResultList = document.getElementById("upload-result-list");
  const uploadResultRows = document.getElementById("upload-result-rows");
  const copyAllLinksBtn = document.getElementById(
    "copy-all-links-btn"
  ) as HTMLButtonElement | null;
  const sendAnotherMultiBtn = document.getElementById(
    "send-another-multi-btn"
  ) as HTMLButtonElement | null;
  const shareUrlInput = byId<HTMLInputElement>("share-url");
  const shareUrlSplit = document.getElementById("share-url-split");
  const receiptFileEl = document.getElementById("receipt-file");
  const receiptSizeEl = document.getElementById("receipt-size");
  const receiptExpiresRow = document.getElementById("receipt-expires-row");
  const receiptExpiresEl = document.getElementById("receipt-expires");
  const toggleQrBtn = document.getElementById(
    "toggle-qr-btn"
  ) as HTMLButtonElement | null;
  const qrWrapEl = document.getElementById("qr-wrap");
  const qrPwCaptionEl = document.getElementById("qr-pw-caption");
  const copyUrlBtn = byId<HTMLButtonElement>("copy-url-btn");
  const shareUrlBtn = document.getElementById(
    "share-url-btn"
  ) as HTMLButtonElement | null;
  const copyCliBtn = document.getElementById(
    "copy-cli-btn"
  ) as HTMLButtonElement | null;
  const revokeDropBtn = document.getElementById(
    "revoke-drop-btn"
  ) as HTMLButtonElement | null;
  const receiptRevokedNotice = document.getElementById("receipt-revoked-notice");
  const copyBgCmdBtn = document.getElementById("copy-bg-cmd") as HTMLButtonElement | null;
  const copyDockerCmdBtn = document.getElementById("copy-docker-cmd") as HTMLButtonElement | null;
  const qrContainer = byId<HTMLElement>("qr-container");
  const downloadQrBtn = byId<HTMLButtonElement>("download-qr-btn");
  const sendAnotherBtn = byId<HTMLButtonElement>("send-another-btn");
  const sendError = byId<HTMLElement>("send-error");
  const sendErrorTitle = byId<HTMLElement>("send-error-title");
  const sendErrorCode = document.getElementById("send-error-code");
  const sendErrorDetail = byId<HTMLElement>("send-error-detail");
  const licenseSection = document.getElementById("license-section");
  const licenseInput = document.getElementById("license-input") as HTMLInputElement | null;
  const ttlSection = document.getElementById("ttl-section");
  const ttlSelector = document.getElementById("ttl-selector") as HTMLSelectElement | null;

  const creditsSection = document.getElementById("credits-section");
  const creditsBalanceBadge = document.getElementById("credits-balance-badge");
  const buyCreditsBtn = document.getElementById(
    "buy-credits-btn"
  ) as HTMLButtonElement | null;
  const creditsFileInput = document.getElementById(
    "credits-file-input"
  ) as HTMLInputElement | null;
  const creditsLoadFileBtn = document.getElementById(
    "credits-load-file-btn"
  ) as HTMLButtonElement | null;
  const creditsOpenInplaceBtn = document.getElementById(
    "credits-open-inplace-btn"
  ) as HTMLButtonElement | null;
  const downloadRemainingCreditsBtn = document.getElementById(
    "download-remaining-credits-btn"
  ) as HTMLButtonElement | null;
  const saveCreditsInplaceBtn = document.getElementById(
    "save-credits-inplace-btn"
  ) as HTMLButtonElement | null;
  const creditsClearBtn = document.getElementById(
    "credits-clear-btn"
  ) as HTMLButtonElement | null;
  const creditsRememberCheckbox = document.getElementById(
    "credits-remember-checkbox"
  ) as HTMLInputElement | null;
  const quotaAdvancedDetails = document.getElementById(
    "quota-advanced-details"
  ) as HTMLDetailsElement | null;
  const creditsPasteInput = document.getElementById(
    "credits-paste-input"
  ) as HTMLTextAreaElement | null;
  const creditsParseErrorEl = document.getElementById("credits-parse-error");
  const creditsCostEstimateEl = document.getElementById("credits-cost-estimate");
  const creditUsedWarning = document.getElementById("credit-used-warning");
  const creditUsedSkipBtn = document.getElementById(
    "credit-used-skip-btn"
  ) as HTMLButtonElement | null;
  const creditUsedCancelBtn = document.getElementById(
    "credit-used-cancel-btn"
  ) as HTMLButtonElement | null;
  const receiptCreditsBanner = document.getElementById("receipt-credits-banner");
  const receiptCreditsRemaining = document.getElementById(
    "receipt-credits-remaining"
  );
  const receiptDownloadCreditsBtn = document.getElementById(
    "receipt-download-credits-btn"
  ) as HTMLButtonElement | null;
  const receiptSaveCreditsInplaceBtn = document.getElementById(
    "receipt-save-credits-inplace-btn"
  ) as HTMLButtonElement | null;

  const headerUpgradeBtn = document.getElementById(
    "header-upgrade-btn"
  ) as HTMLButtonElement | null;
  const sendUpgradeBanner = document.getElementById("send-upgrade-banner");
  const sendUpgradeBannerText = document.getElementById("send-upgrade-banner-text");
  const sendUpgradeBtn = document.getElementById(
    "send-upgrade-btn"
  ) as HTMLButtonElement | null;
  const paymentModal = document.getElementById("payment-modal");
  const paymentModalTitle = document.getElementById("payment-modal-title");
  const paymentModalSubtitle = document.getElementById("payment-modal-subtitle");
  const paymentModalClose = document.getElementById(
    "payment-modal-close"
  ) as HTMLButtonElement | null;
  const paymentModalError = document.getElementById("payment-modal-error");
  const paymentStepTiers = document.getElementById("payment-step-tiers");
  const paymentTiersGrid = document.getElementById("payment-tiers-grid");
  const paymentContinueBtn = document.getElementById(
    "payment-continue-btn"
  ) as HTMLButtonElement | null;
  const paymentStepPending = document.getElementById("payment-step-pending");
  const paymentOpenCheckoutLink = document.getElementById(
    "payment-open-checkout-link"
  ) as HTMLAnchorElement | null;
  const paymentCancelBtn = document.getElementById(
    "payment-cancel-btn"
  ) as HTMLButtonElement | null;
  const paymentStepMint = document.getElementById("payment-step-mint");
  const paymentMintRedirectNote = document.getElementById(
    "payment-mint-redirect-note"
  );
  const paymentMintStatus = document.getElementById("payment-mint-status");
  const paymentMintBtn = document.getElementById(
    "payment-mint-btn"
  ) as HTMLButtonElement | null;
  const paymentMintCancelBtn = document.getElementById(
    "payment-mint-cancel-btn"
  ) as HTMLButtonElement | null;
  const paymentStepMintDone = document.getElementById("payment-step-mint-done");
  const paymentMintDoneTitle = document.getElementById("payment-mint-done-title");
  const paymentMintDoneHint = document.getElementById("payment-mint-done-hint");
  const paymentMintRememberCheckbox = document.getElementById(
    "payment-mint-remember-checkbox"
  ) as HTMLInputElement | null;
  const paymentMintDoneCloseBtn = document.getElementById(
    "payment-mint-done-close-btn"
  ) as HTMLButtonElement | null;
  const paymentMintRedownloadBtn = document.getElementById(
    "payment-mint-redownload-btn"
  ) as HTMLButtonElement | null;
  const paymentStepReady = document.getElementById("payment-step-ready");
  const paymentLicenseOutput = document.getElementById(
    "payment-license-output"
  ) as HTMLInputElement | null;
  const paymentUseLicenseBtn = document.getElementById(
    "payment-use-license-btn"
  ) as HTMLButtonElement | null;
  const paymentCopyLicenseBtn = document.getElementById(
    "payment-copy-license-btn"
  ) as HTMLButtonElement | null;

  let paymentTiers: PaymentTier[] = [];
  let selectedTierId: string | null = null;
  let activePaymentOrder: { invoiceId: string; claimSecret: string } | null = null;
  let paidMintOrder: {
    invoiceId: string;
    claimSecret: string;
    units: number;
  } | null = null;
  let pendingMintBatch: {
    invoiceId: string;
    kid: string;
    cert: string;
    spkiDer: Uint8Array;
    blindedStates: BlindedMessageState[];
    blindedMessages: string[];
  } | null = null;
  let activePaymentFromRedirect = false;
  let paymentPollTimer: ReturnType<typeof setTimeout> | null = null;
  let paymentModalOpener: HTMLElement | null = null;
  let pendingBuyClaim: BuyClaimFragment | null = initialBuyClaim;

  // In-memory .ndcredits passbook (ZERO browser storage; Rule 7).
  let walletCredits: string[] = [];
  let walletEpochCerts: Record<string, string> = {};
  let hasUnsavedCredits = false;
  let creditsFileHandle: FsaOpenFileHandle | null = null;
  let creditUsedTokensPendingRemoval: string[] = [];
  let creditUsedResumeState: PausedUploadState | null = null;
  let lastUploadUsedCredits = false;
  let lastMintedFilename = "nulldrop-credits.ndcredits";
  let lastMintedGib = "";
  let isFormLocked = false;

  const zeroizePendingMintBatch = () => {
    if (!pendingMintBatch) return;
    for (const st of pendingMintBatch.blindedStates) {
      zeroize(st.randomizer);
      zeroize(st.secret);
      zeroize(st.preparedMsg);
      zeroize(st.rInv);
      zeroize(st.blindedMsg);
    }
    zeroize(pendingMintBatch.spkiDer);
    pendingMintBatch = null;
  };

  const stopPaymentPolling = () => {
    if (paymentPollTimer !== null) {
      clearTimeout(paymentPollTimer);
      paymentPollTimer = null;
    }
  };

  const showPaymentError = (msg: string) => {
    if (!paymentModalError) return;
    paymentModalError.textContent = msg;
    show(paymentModalError);
  };

  const hidePaymentError = () => {
    if (!paymentModalError) return;
    paymentModalError.textContent = "";
    hide(paymentModalError);
  };

  const setPaymentStep = (
    step: "tiers" | "pending" | "mint" | "mint-done" | "ready"
  ) => {
    if (paymentStepTiers) {
      if (step === "tiers") show(paymentStepTiers);
      else hide(paymentStepTiers);
    }
    if (paymentStepPending) {
      if (step === "pending") show(paymentStepPending);
      else hide(paymentStepPending);
    }
    if (paymentStepMint) {
      if (step === "mint") show(paymentStepMint);
      else hide(paymentStepMint);
    }
    if (paymentStepMintDone) {
      if (step === "mint-done") show(paymentStepMintDone);
      else hide(paymentStepMintDone);
    }
    if (paymentStepReady) {
      if (step === "ready") show(paymentStepReady);
      else hide(paymentStepReady);
    }
  };

  const closePaymentModal = () => {
    stopPaymentPolling();
    activePaymentOrder = null;
    paidMintOrder = null;
    activePaymentFromRedirect = false;
    pendingBuyClaim = null;
    zeroizePendingMintBatch();
    if (paymentMintStatus) {
      paymentMintStatus.textContent = "";
      hide(paymentMintStatus);
    }
    if (paymentMintRedirectNote) {
      hide(paymentMintRedirectNote);
    }
    if (paymentMintBtn) {
      paymentMintBtn.disabled = false;
    }
    if (paymentLicenseOutput) {
      paymentLicenseOutput.value = "";
    }
    if (paymentOpenCheckoutLink) {
      paymentOpenCheckoutLink.href = "#";
      hide(paymentOpenCheckoutLink);
    }
    hidePaymentError();
    if (paymentModal) {
      hide(paymentModal);
    }
    if (paymentModalOpener) {
      paymentModalOpener.focus();
      paymentModalOpener = null;
    }
  };

  const renderPaymentTiers = () => {
    if (!paymentTiersGrid) return;
    const creditsModeModal = currentCapabilities.credits_enabled === true;
    if (paymentModalTitle) {
      paymentModalTitle.textContent = t(
        creditsModeModal ? "payment.modal.title_credits" : "payment.modal.title"
      );
    }
    if (paymentModalSubtitle) {
      paymentModalSubtitle.textContent = t(
        creditsModeModal
          ? "payment.modal.subtitle_credits"
          : "payment.modal.subtitle"
      );
    }
    paymentTiersGrid.textContent = "";
    for (const tier of paymentTiers) {
      const card = document.createElement("button");
      card.type = "button";
      card.className =
        tier.id === selectedTierId
          ? "payment-tier-card payment-tier-card--selected"
          : "payment-tier-card";
      card.setAttribute("aria-pressed", String(tier.id === selectedTierId));
      card.dataset.tierId = tier.id;

      const top = document.createElement("div");
      top.className = "payment-tier-card__top";

      const nameEl = document.createElement("span");
      nameEl.className = "payment-tier-card__name";
      nameEl.textContent = tier.label;

      const priceEl = document.createElement("span");
      priceEl.className = "payment-tier-card__price";
      priceEl.textContent = formatTierPrice(tier.price_cents, tier.currency);

      top.appendChild(nameEl);
      top.appendChild(priceEl);

      const metaEl = document.createElement("span");
      metaEl.className = "payment-tier-card__meta";
      if (creditsModeModal && typeof tier.credits === "number") {
        const unitBytes =
          currentCapabilities.credit_unit_bytes ?? CREDIT_UNIT_BYTES;
        metaEl.textContent = t("payment.modal.tier_meta_credits", {
          gib: formatCreditsAsGib(tier.credits, unitBytes),
          credits: tier.credits,
          size: formatBytes(tier.max_drop_bytes),
        });
      } else {
        const days = Math.max(1, Math.round(tier.max_ttl_secs / 86_400));
        metaEl.textContent = t("payment.modal.tier_meta", {
          size: formatBytes(tier.max_drop_bytes),
          days,
        });
      }

      card.appendChild(top);
      card.appendChild(metaEl);

      card.addEventListener("click", () => {
        selectedTierId = tier.id;
        renderPaymentTiers();
      });

      paymentTiersGrid.appendChild(card);
    }
    if (paymentContinueBtn) {
      paymentContinueBtn.disabled = !selectedTierId;
    }
  };

  const pollActivePaymentOrder = (paymentPath: string) => {
    stopPaymentPolling();
    const order = activePaymentOrder;
    if (!order) return;

    void client
      .pollPaymentOrder(paymentPath, order.invoiceId, order.claimSecret)
      .then((res) => {
        if (
          !activePaymentOrder ||
          activePaymentOrder.invoiceId !== order.invoiceId
        ) {
          return;
        }
        if (res.status === "paid") {
          if (
            currentCapabilities.credits_enabled === true &&
            (res.units === undefined || res.units >= 1)
          ) {
            stopPaymentPolling();
            paidMintOrder = {
              invoiceId: order.invoiceId,
              claimSecret: order.claimSecret,
              units: res.units ?? 1,
            };
            activePaymentOrder = null;
            hidePaymentError();
            if (paymentMintBtn) {
              paymentMintBtn.disabled = false;
              paymentMintBtn.textContent = t(
                activePaymentFromRedirect
                  ? "payment.modal.mint_btn_redirect"
                  : "payment.modal.mint_btn"
              );
            }
            if (paymentMintRedirectNote) {
              if (activePaymentFromRedirect) {
                show(paymentMintRedirectNote);
              } else {
                hide(paymentMintRedirectNote);
              }
            }
            setPaymentStep("mint");
            return;
          }
          if (res.license_blob) {
            stopPaymentPolling();
            activePaymentOrder = null;
            hidePaymentError();
            if (paymentLicenseOutput) {
              paymentLicenseOutput.value = res.license_blob;
            }
            setPaymentStep("ready");
            return;
          }
        }
        if (res.status === "expired") {
          stopPaymentPolling();
          activePaymentOrder = null;
          showPaymentError(t("payment.modal.error_expired"));
          return;
        }
        paymentPollTimer = setTimeout(() => {
          pollActivePaymentOrder(paymentPath);
        }, 2000);
      })
      .catch((err) => {
        if (
          !activePaymentOrder ||
          activePaymentOrder.invoiceId !== order.invoiceId
        ) {
          return;
        }
        if (err instanceof RelayHttpError && err.status === 404) {
          stopPaymentPolling();
          activePaymentOrder = null;
          showPaymentError(t("payment.modal.error_expired"));
          return;
        }
        paymentPollTimer = setTimeout(() => {
          pollActivePaymentOrder(paymentPath);
        }, 3000);
      });
  };

  const openPaymentModal = async (
    opener: HTMLElement | null,
    preferredTierId?: string | null
  ) => {
    const paymentUrl = currentCapabilities.payment_url;
    if (!currentCapabilities.payment_enabled || !paymentUrl) return;

    if (!isSameOriginPaymentPath(paymentUrl)) {
      if (isSafeCheckoutUrl(paymentUrl)) {
        window.open(paymentUrl, "_blank", "noopener,noreferrer");
      }
      return;
    }

    paymentModalOpener = opener;
    activePaymentFromRedirect = false;
    paidMintOrder = null;
    zeroizePendingMintBatch();
    hidePaymentError();
    stopPaymentPolling();
    activePaymentOrder = null;
    setPaymentStep("tiers");
    if (paymentContinueBtn) {
      paymentContinueBtn.disabled = true;
      paymentContinueBtn.textContent = t("payment.modal.continue");
    }
    if (paymentModal) {
      show(paymentModal);
    }
    if (paymentModalClose) {
      paymentModalClose.focus();
    }

    if (paymentTiers.length === 0) {
      try {
        const data = await client.getPaymentTiers(paymentUrl);
        paymentTiers = data.tiers;
      } catch {
        showPaymentError(t("payment.modal.error_load"));
        return;
      }
    }

    if (preferredTierId && paymentTiers.some((tier) => tier.id === preferredTierId)) {
      selectedTierId = preferredTierId;
    } else if (!selectedTierId && paymentTiers.length > 0) {
      selectedTierId = paymentTiers[0].id;
    }
    renderPaymentTiers();
  };

  const openPaymentClaimFlow = (claim: BuyClaimFragment, paymentPath: string) => {
    hidePaymentError();
    activePaymentFromRedirect = true;
    paidMintOrder = null;
    zeroizePendingMintBatch();
    activePaymentOrder = {
      invoiceId: claim.invoiceId,
      claimSecret: claim.claimSecret,
    };
    if (paymentOpenCheckoutLink) {
      paymentOpenCheckoutLink.href = "#";
      hide(paymentOpenCheckoutLink);
    }
    setPaymentStep("pending");
    if (paymentModal) {
      show(paymentModal);
    }
    pollActivePaymentOrder(paymentPath);
  };

  const updateUpgradeBanner = () => {
    if (!sendUpgradeBanner || !sendUpgradeBannerText) return;
    const caps = currentCapabilities;
    const hasLicense = Boolean(licenseInput && licenseInput.value.trim().length > 0);
    if (
      !caps.payment_enabled ||
      !caps.payment_url ||
      sendMode !== "file" ||
      selectedFiles.length === 0 ||
      caps.max_drop_bytes <= 0 ||
      hasLicense
    ) {
      hide(sendUpgradeBanner);
      return;
    }
    const totalBytes = selectedFiles.reduce((acc, f) => acc + f.size, 0);
    const estimatedWireBytes = estimateV2WireBytes(totalBytes);
    if (estimatedWireBytes <= caps.max_drop_bytes) {
      hide(sendUpgradeBanner);
      return;
    }
    if (caps.credits_enabled && walletCredits.length > 0) {
      const unitBytes = caps.credit_unit_bytes ?? CREDIT_UNIT_BYTES;
      const longMult =
        caps.credit_ttl_long_multiplier ?? CREDIT_TTL_LONG_MULTIPLIER;
      const activeTtl =
        ttlSection && !ttlSection.hidden ? currentTtlSecs : undefined;
      if (
        walletCredits.length >=
        creditsRequired(estimatedWireBytes, activeTtl, unitBytes, longMult)
      ) {
        hide(sendUpgradeBanner);
        return;
      }
    }
    if (sendUpgradeBtn) {
      sendUpgradeBtn.textContent = t(
        caps.credits_enabled ? "payment.buy_credits_btn" : "payment.upgrade_btn"
      );
    }
    const rec = recommendTierForSize(totalBytes, paymentTiers);
    if (rec) {
      sendUpgradeBannerText.textContent = t("payment.upgrade_banner_fit", {
        size: formatBytes(totalBytes),
        limit: formatBytes(caps.max_drop_bytes),
        tier: rec.label,
        price: formatTierPrice(rec.price_cents, rec.currency),
      });
      if (sendUpgradeBtn) {
        sendUpgradeBtn.dataset.recommendedTier = rec.id;
      }
    } else {
      sendUpgradeBannerText.textContent = t("payment.upgrade_banner_generic", {
        size: formatBytes(totalBytes),
        limit: formatBytes(caps.max_drop_bytes),
      });
      if (sendUpgradeBtn) {
        delete sendUpgradeBtn.dataset.recommendedTier;
      }
    }
    show(sendUpgradeBanner);
  };

  if (headerUpgradeBtn) {
    headerUpgradeBtn.addEventListener("click", () => {
      void openPaymentModal(headerUpgradeBtn);
    });
  }
  if (buyCreditsBtn) {
    buyCreditsBtn.addEventListener("click", () => {
      void openPaymentModal(buyCreditsBtn);
    });
  }
  if (sendUpgradeBtn) {
    sendUpgradeBtn.addEventListener("click", () => {
      const recId = sendUpgradeBtn.dataset.recommendedTier ?? null;
      void openPaymentModal(sendUpgradeBtn, recId);
    });
  }
  if (paymentModalClose) {
    paymentModalClose.addEventListener("click", closePaymentModal);
  }
  if (paymentCancelBtn) {
    paymentCancelBtn.addEventListener("click", closePaymentModal);
  }
  if (paymentMintCancelBtn) {
    paymentMintCancelBtn.addEventListener("click", closePaymentModal);
  }
  if (paymentModal) {
    paymentModal.addEventListener("click", (ev) => {
      if (ev.target === paymentModal) {
        closePaymentModal();
      }
    });
  }
  document.addEventListener("keydown", (ev) => {
    if (
      ev.key === "Escape" &&
      paymentModal &&
      !paymentModal.classList.contains("hidden")
    ) {
      ev.preventDefault();
      closePaymentModal();
    }
  });
  if (paymentContinueBtn) {
    paymentContinueBtn.addEventListener("click", async () => {
      const paymentPath = currentCapabilities.payment_url;
      if (!paymentPath || !isSameOriginPaymentPath(paymentPath) || !selectedTierId) {
        return;
      }
      hidePaymentError();
      paymentContinueBtn.disabled = true;
      paymentContinueBtn.textContent = t("payment.modal.creating");
      try {
        const checkout = await client.createPaymentCheckout(
          paymentPath,
          selectedTierId
        );
        if (!isSafeCheckoutUrl(checkout.checkout_url)) {
          throw new Error("Unsafe checkout URL");
        }
        activePaymentOrder = {
          invoiceId: checkout.invoice_id,
          claimSecret: checkout.claim_secret,
        };
        if (paymentOpenCheckoutLink) {
          paymentOpenCheckoutLink.href = checkout.checkout_url;
          show(paymentOpenCheckoutLink);
        }
        setPaymentStep("pending");
        window.open(checkout.checkout_url, "_blank", "noopener,noreferrer");
        pollActivePaymentOrder(paymentPath);
      } catch {
        showPaymentError(t("payment.modal.error_checkout"));
        paymentContinueBtn.disabled = false;
        paymentContinueBtn.textContent = t("payment.modal.continue");
      }
    });
  }
  if (paymentCopyLicenseBtn && paymentLicenseOutput) {
    paymentCopyLicenseBtn.addEventListener("click", () => {
      const blob = paymentLicenseOutput.value.trim();
      if (!blob) return;
      void copyWithFeedback(blob, paymentCopyLicenseBtn);
    });
  }
  if (paymentUseLicenseBtn && paymentLicenseOutput) {
    paymentUseLicenseBtn.addEventListener("click", () => {
      const blob = paymentLicenseOutput.value.trim();
      if (!blob) return;
      if (licenseSection) {
        licenseSection.hidden = false;
      }
      if (licenseInput) {
        licenseInput.value = blob;
        licenseInput.dispatchEvent(new Event("input"));
      }
      closePaymentModal();
    });
  }

  let currentCapabilities: Capabilities = { ...DEFAULT_CAPABILITIES };
  let currentTtlSecs: number | undefined;
  let lastDropExpiresAt: string | null = null;
  let lastReceiptFileName: string | null = null;
  let lastReceiptBundleCount: number | null = null;
  let lastDicewareEntropyBits: number | null = null;
  let sendMode: "file" | "text" = "file";
  let activeMultiFileNotice: "cap" | null = null;
  let expiryCountdownTimer: ReturnType<typeof setInterval> | null = null;
  let appendOnNextFilePick = false;

  const triggerPassbookDownload = (filename = "nulldrop-credits.ndcredits") => {
    if (walletCredits.length === 0) return;
    const text = formatPassbook(walletCredits, walletEpochCerts);
    const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objectUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    hasUnsavedCredits = false;
  };

  const savePassbookInPlace = async (btn?: HTMLButtonElement | null) => {
    if (!creditsFileHandle || walletCredits.length === 0) return;
    const text = formatPassbook(walletCredits, walletEpochCerts);
    const writable = await creditsFileHandle.createWritable();
    try {
      await writable.write(new TextEncoder().encode(text));
      await writable.close();
      hasUnsavedCredits = false;
      if (btn) {
        const origKey = btn.dataset.i18n;
        btn.classList.add("btn--copied");
        btn.textContent = t("send.credits.saved_inplace");
        setTimeout(() => {
          btn.classList.remove("btn--copied");
          if (origKey) {
            btn.textContent = t(origKey as Parameters<typeof t>[0]);
          }
        }, COPY_FEEDBACK_MS);
      }
    } catch (err) {
      try {
        await writable.abort();
      } catch {
        // Ignore abort cleanup error
      }
      throw err;
    }
  };

  const refreshCreditsUi = () => {
    const caps = currentCapabilities;
    const unitBytes = caps.credit_unit_bytes ?? CREDIT_UNIT_BYTES;
    const hasCredits = walletCredits.length > 0;
    const hasLicense = Boolean(
      licenseInput && licenseInput.value.trim().length > 0
    );
    const showCreditsSection = Boolean(caps.credits_enabled) || hasCredits;
    const showLicenseSection =
      caps.require_license ||
      caps.licensed_max_ttl_secs > caps.free_max_ttl_secs ||
      Boolean(caps.payment_enabled && caps.payment_url);

    if (creditsSection) {
      creditsSection.hidden = !showCreditsSection;
    }
    if (quotaAdvancedDetails) {
      quotaAdvancedDetails.hidden = !(showCreditsSection || showLicenseSection);
      if (caps.require_license) {
        quotaAdvancedDetails.open = true;
      }
    }
    if (buyCreditsBtn) {
      if (caps.credits_enabled && caps.payment_enabled && caps.payment_url) {
        show(buyCreditsBtn);
      } else {
        hide(buyCreditsBtn);
      }
    }
    const balanceGib = formatCreditsAsGib(walletCredits.length, unitBytes);
    if (creditsBalanceBadge) {
      creditsBalanceBadge.textContent = hasCredits
        ? t("send.credits.balance", {
            count: walletCredits.length,
            gib: balanceGib,
          })
        : t("send.credits.balance_empty");
      creditsBalanceBadge.classList.toggle(
        "credits-balance-badge--active",
        hasCredits
      );
    }
    if (downloadRemainingCreditsBtn) {
      if (hasCredits) {
        downloadRemainingCreditsBtn.textContent = t(
          "send.credits.download_remaining",
          { gib: balanceGib }
        );
        show(downloadRemainingCreditsBtn);
      } else {
        hide(downloadRemainingCreditsBtn);
      }
    }
    if (creditsClearBtn) {
      if (hasCredits) show(creditsClearBtn);
      else hide(creditsClearBtn);
    }
    const fsaWindow =
      typeof window !== "undefined" ? (window as WindowWithFsa) : undefined;
    if (creditsOpenInplaceBtn) {
      if (typeof fsaWindow?.showOpenFilePicker === "function") {
        show(creditsOpenInplaceBtn);
      } else {
        hide(creditsOpenInplaceBtn);
      }
    }
    if (saveCreditsInplaceBtn) {
      if (hasCredits && creditsFileHandle !== null) {
        show(saveCreditsInplaceBtn);
      } else {
        hide(saveCreditsInplaceBtn);
      }
    }
    if (licenseInput) {
      licenseInput.disabled = isFormLocked || hasCredits;
    }
    if (creditsPasteInput) {
      creditsPasteInput.disabled = isFormLocked || hasLicense;
    }
    if (creditsLoadFileBtn) {
      creditsLoadFileBtn.disabled = isFormLocked || hasLicense;
    }
    if (creditsOpenInplaceBtn) {
      creditsOpenInplaceBtn.disabled = isFormLocked || hasLicense;
    }
    if (creditsRememberCheckbox) {
      creditsRememberCheckbox.disabled = isFormLocked || hasLicense;
    }

    if (ttlSection && ttlSelector) {
      const ttlEnabled =
        hasLicense || (Boolean(caps.credits_enabled) && hasCredits);
      ttlSection.hidden = !ttlEnabled;
      if (!ttlEnabled) {
        ttlSelector.value = "";
        currentTtlSecs = undefined;
      }
    }

    if (creditsCostEstimateEl) {
      let stagedBytes = 0;
      let hasStaged = false;
      if (sendMode === "text") {
        const raw = secretTextarea?.value ?? "";
        if (raw.length > 0) {
          stagedBytes = new TextEncoder().encode(raw).length;
          hasStaged = true;
        }
      } else if (selectedFiles.length > 0) {
        stagedBytes = selectedFiles.reduce((acc, f) => acc + f.size, 0);
        hasStaged = true;
      }

      if (hasCredits && !hasLicense && hasStaged) {
        const estWire = estimateV2WireBytes(stagedBytes);
        const longMult =
          caps.credit_ttl_long_multiplier ?? CREDIT_TTL_LONG_MULTIPLIER;
        const activeTtl =
          ttlSection && !ttlSection.hidden ? currentTtlSecs : undefined;
        const mult = ttlMultiplierForSecs(activeTtl, longMult);
        const req = creditsRequired(estWire, activeTtl, unitBytes, longMult);
        const costGib = formatCreditsAsGib(req, unitBytes);
        if (walletCredits.length >= req) {
          creditsCostEstimateEl.textContent = t("send.credits.cost_estimate", {
            credits: req,
            gib: costGib,
            mult,
          });
          creditsCostEstimateEl.classList.remove(
            "credits-cost-estimate--insufficient"
          );
        } else {
          creditsCostEstimateEl.textContent = t(
            "send.credits.cost_insufficient",
            {
              required: req,
              gib: costGib,
              mult,
              available: balanceGib,
            }
          );
          creditsCostEstimateEl.classList.add(
            "credits-cost-estimate--insufficient"
          );
        }
        show(creditsCostEstimateEl);
      } else {
        creditsCostEstimateEl.textContent = "";
        hide(creditsCostEstimateEl);
      }
    }
  };

  const mergeIntoWallet = (
    newCredits: readonly string[],
    newEpochCerts: Readonly<Record<string, string>>,
    markUnsaved: boolean
  ) => {
    const seen = new Set(walletCredits);
    for (const tok of newCredits) {
      if (!seen.has(tok)) {
        seen.add(tok);
        walletCredits.push(tok);
      }
    }
    for (const [k, v] of Object.entries(newEpochCerts)) {
      walletEpochCerts[k] = v;
    }
    if (creditsRememberCheckbox?.checked) {
      saveRememberedCredits(walletCredits, walletEpochCerts);
      hasUnsavedCredits = false;
    } else if (markUnsaved && walletCredits.length > 0) {
      hasUnsavedCredits = true;
    }
    if (creditsParseErrorEl) {
      creditsParseErrorEl.textContent = "";
      hide(creditsParseErrorEl);
    }
    refreshCreditsUi();
    updateUpgradeBanner();
  };

  const removeCreditsFromWallet = (usedTokens: readonly string[]) => {
    const usedSet = new Set(usedTokens);
    walletCredits = walletCredits.filter((tok) => !usedSet.has(tok));
    if (creditsRememberCheckbox?.checked) {
      saveRememberedCredits(walletCredits, walletEpochCerts);
      hasUnsavedCredits = false;
    } else {
      hasUnsavedCredits = walletCredits.length > 0;
    }
    if (creditsPasteInput && creditsPasteInput.value.trim().length > 0) {
      creditsPasteInput.value = "";
    }
    refreshCreditsUi();
    updateUpgradeBanner();
  };

  if (creditsRememberCheckbox) {
    creditsRememberCheckbox.addEventListener("change", () => {
      if (paymentMintRememberCheckbox) {
        paymentMintRememberCheckbox.checked = creditsRememberCheckbox.checked;
      }
      if (creditsRememberCheckbox.checked) {
        saveRememberedCredits(walletCredits, walletEpochCerts);
        if (walletCredits.length > 0) {
          hasUnsavedCredits = false;
        }
      } else {
        clearRememberedCredits();
      }
    });
  }

  if (paymentMintRememberCheckbox) {
    paymentMintRememberCheckbox.addEventListener("change", () => {
      const checked = paymentMintRememberCheckbox.checked;
      if (creditsRememberCheckbox) {
        creditsRememberCheckbox.checked = checked;
      }
      if (checked) {
        saveRememberedCredits(walletCredits, walletEpochCerts);
        if (walletCredits.length > 0) {
          hasUnsavedCredits = false;
        }
      } else {
        clearRememberedCredits();
      }
    });
  }

  if (paymentMintDoneCloseBtn) {
    paymentMintDoneCloseBtn.addEventListener("click", () => {
      closePaymentModal();
    });
  }

  if (paymentMintRedownloadBtn) {
    paymentMintRedownloadBtn.addEventListener("click", () => {
      triggerPassbookDownload(lastMintedFilename);
      refreshCreditsUi();
    });
  }

  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("beforeunload", (ev: BeforeUnloadEvent) => {
      if (walletCredits.length > 0 && hasUnsavedCredits) {
        ev.preventDefault();
        ev.returnValue = "";
      }
    });
  }

  if (paymentMintBtn) {
    paymentMintBtn.addEventListener("click", async () => {
      const paymentPath = currentCapabilities.payment_url;
      const order = paidMintOrder;
      if (!paymentPath || !order || !isSameOriginPaymentPath(paymentPath)) {
        return;
      }
      hidePaymentError();
      paymentMintBtn.disabled = true;
      if (paymentMintStatus) {
        paymentMintStatus.textContent = t("payment.modal.minting");
        show(paymentMintStatus);
      }

      try {
        if (!pendingMintBatch || pendingMintBatch.invoiceId !== order.invoiceId) {
          const [vendingEpochsRes, relayEpochsRes] = await Promise.all([
            client.getPaymentEpochs(paymentPath),
            client.getRelayCreditEpochs().catch((err) => {
              if (err instanceof RelayHttpError && err.status === 404) {
                return { epochs: [] };
              }
              throw err;
            }),
          ]);
          const activeEpoch = choosePreferredEpoch(vendingEpochsRes.epochs);
          if (!activeEpoch) {
            throw new Error("No active epoch available from vending service");
          }
          const verifiedEpoch = await crossCheckEpochKeys(
            activeEpoch,
            relayEpochsRes.epochs
          );
          const blindedStates: BlindedMessageState[] = [];
          const blindedMessages: string[] = [];
          for (let i = 0; i < order.units; i++) {
            const st = await blindMessage(verifiedEpoch.parsedKey);
            blindedStates.push(st);
            blindedMessages.push(st.blindedMsgB64);
          }
          pendingMintBatch = {
            invoiceId: order.invoiceId,
            kid: verifiedEpoch.kid,
            cert: verifiedEpoch.cert,
            spkiDer: new Uint8Array(verifiedEpoch.parsedKey.spkiDer),
            blindedStates,
            blindedMessages,
          };
        }

        const mintRes = await client.mintPaymentCredits(
          paymentPath,
          order.invoiceId,
          order.claimSecret,
          pendingMintBatch.kid,
          pendingMintBatch.blindedMessages
        );

        if (
          mintRes.kid !== pendingMintBatch.kid ||
          mintRes.epoch_cert !== pendingMintBatch.cert ||
          mintRes.blind_signatures.length !==
            pendingMintBatch.blindedStates.length
        ) {
          throw new Error("Unexpected mint response from vending service");
        }

        const freshTokens: string[] = [];
        for (let i = 0; i < pendingMintBatch.blindedStates.length; i++) {
          const blindSigBytes = base64UrlDecode(mintRes.blind_signatures[i]);
          if (!blindSigBytes) {
            throw new Error("Invalid base64url blind signature");
          }
          const st = pendingMintBatch.blindedStates[i];
          const sigBytes = await unblindAndVerify(
            pendingMintBatch.spkiDer,
            st.preparedMsg,
            st.rInv,
            blindSigBytes
          );
          freshTokens.push(
            formatCreditToken(mintRes.kid, st.preparedMsg, sigBytes)
          );
        }

        const mintedFilename = `nulldrop-credits-${mintRes.kid}.ndcredits`;
        const unitBytes =
          currentCapabilities.credit_unit_bytes ?? CREDIT_UNIT_BYTES;
        lastMintedFilename = mintedFilename;
        lastMintedGib = formatCreditsAsGib(freshTokens.length, unitBytes);

        mergeIntoWallet(
          freshTokens,
          { [mintRes.kid]: mintRes.epoch_cert },
          true
        );
        triggerPassbookDownload(mintedFilename);
        refreshCreditsUi();
        zeroizePendingMintBatch();
        paidMintOrder = null;
        if (paymentMintStatus) {
          paymentMintStatus.textContent = "";
          hide(paymentMintStatus);
        }
        if (paymentMintDoneTitle) {
          paymentMintDoneTitle.textContent = t("payment.modal.mint_done_title", {
            gib: lastMintedGib,
          });
        }
        if (paymentMintDoneHint) {
          paymentMintDoneHint.textContent = t("payment.modal.mint_done_hint", {
            filename: lastMintedFilename,
          });
        }
        if (paymentMintRememberCheckbox) {
          paymentMintRememberCheckbox.checked = Boolean(
            creditsRememberCheckbox?.checked
          );
        }
        setPaymentStep("mint-done");
        if (paymentMintDoneCloseBtn) {
          paymentMintDoneCloseBtn.focus();
        }
      } catch (err) {
        if (paymentMintStatus) {
          hide(paymentMintStatus);
        }
        if (err instanceof RelayHttpError && err.code === "ALREADY_MINTED") {
          zeroizePendingMintBatch();
          paidMintOrder = null;
          showPaymentError(t("payment.modal.error_already_minted"));
          paymentMintBtn.disabled = true;
          return;
        }
        const msg = err instanceof Error ? err.message : "";
        if (msg.includes("key-tagging") || msg.includes("Epoch key mismatch")) {
          zeroizePendingMintBatch();
          showPaymentError(t("payment.modal.error_epoch_mismatch"));
          paymentMintBtn.disabled = false;
          return;
        }
        showPaymentError(t("payment.modal.error_mint"));
        paymentMintBtn.disabled = false;
      }
    });
  }

  if (creditsLoadFileBtn && creditsFileInput) {
    creditsLoadFileBtn.addEventListener("click", () => {
      if (!creditsFileInput.disabled) {
        creditsFileInput.value = "";
        creditsFileInput.click();
      }
    });
    creditsFileInput.addEventListener("change", async () => {
      const f = creditsFileInput.files?.[0];
      creditsFileInput.value = "";
      if (!f) return;
      try {
        const text = await f.text();
        const parsed = parsePassbook(text);
        if (parsed.credits.length === 0) {
          throw new Error("No credits found in file");
        }
        creditsFileHandle = null;
        hasUnsavedCredits = false;
        mergeIntoWallet(parsed.credits, parsed.epochCerts, false);
      } catch {
        if (creditsParseErrorEl) {
          creditsParseErrorEl.textContent = t("send.credits.parse_error");
          show(creditsParseErrorEl);
        }
      }
    });
  }

  if (creditsOpenInplaceBtn) {
    creditsOpenInplaceBtn.addEventListener("click", async () => {
      const fsaWindow = window as WindowWithFsa;
      if (typeof fsaWindow.showOpenFilePicker !== "function") return;
      try {
        const handles = await fsaWindow.showOpenFilePicker({
          multiple: false,
          types: [
            {
              description: "NullDrop Quota Credits",
              accept: { "text/plain": [".ndcredits", ".txt"] },
            },
          ],
        });
        const handle = handles[0];
        if (!handle) return;
        const file = await handle.getFile();
        const text = await file.text();
        const parsed = parsePassbook(text);
        if (parsed.credits.length === 0) {
          throw new Error("No credits found in file");
        }
        creditsFileHandle = handle;
        hasUnsavedCredits = false;
        mergeIntoWallet(parsed.credits, parsed.epochCerts, false);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        if (creditsParseErrorEl) {
          creditsParseErrorEl.textContent = t("send.credits.parse_error");
          show(creditsParseErrorEl);
        }
      }
    });
  }

  if (creditsPasteInput) {
    creditsPasteInput.addEventListener("input", () => {
      const raw = creditsPasteInput.value.trim();
      if (!raw) {
        if (creditsParseErrorEl) {
          creditsParseErrorEl.textContent = "";
          hide(creditsParseErrorEl);
        }
        refreshCreditsUi();
        return;
      }
      // Smart paste: ndl1. routes to legacy single-use license input only when
      // no credits are loaded and the license section is active.
      if (raw.startsWith("ndl1.")) {
        if (
          walletCredits.length === 0 &&
          licenseInput &&
          licenseSection &&
          !licenseSection.hidden
        ) {
          licenseInput.value = raw;
          creditsPasteInput.value = "";
          if (creditsParseErrorEl) {
            creditsParseErrorEl.textContent = "";
            hide(creditsParseErrorEl);
          }
          refreshCreditsUi();
          updateUpgradeBanner();
        } else {
          creditsPasteInput.value = "";
          if (creditsParseErrorEl) {
            creditsParseErrorEl.textContent = t(
              "send.credits.mutual_exclusion_license"
            );
            show(creditsParseErrorEl);
          }
        }
        return;
      }
      try {
        const parsed = parsePassbook(raw);
        if (parsed.credits.length === 0) {
          throw new Error("No credits found");
        }
        mergeIntoWallet(parsed.credits, parsed.epochCerts, false);
      } catch {
        if (creditsParseErrorEl) {
          creditsParseErrorEl.textContent = t("send.credits.parse_error");
          show(creditsParseErrorEl);
        }
      }
    });
  }

  if (downloadRemainingCreditsBtn) {
    downloadRemainingCreditsBtn.addEventListener("click", () => {
      triggerPassbookDownload();
      refreshCreditsUi();
    });
  }

  if (saveCreditsInplaceBtn) {
    saveCreditsInplaceBtn.addEventListener("click", () => {
      void savePassbookInPlace(saveCreditsInplaceBtn).then(() => {
        refreshCreditsUi();
      });
    });
  }

  if (receiptDownloadCreditsBtn) {
    receiptDownloadCreditsBtn.addEventListener("click", () => {
      triggerPassbookDownload();
      refreshCreditsUi();
    });
  }

  if (receiptSaveCreditsInplaceBtn) {
    receiptSaveCreditsInplaceBtn.addEventListener("click", () => {
      void savePassbookInPlace(receiptSaveCreditsInplaceBtn).then(() => {
        refreshCreditsUi();
      });
    });
  }

  if (creditsClearBtn) {
    creditsClearBtn.addEventListener("click", () => {
      walletCredits = [];
      walletEpochCerts = {};
      hasUnsavedCredits = false;
      creditsFileHandle = null;
      creditUsedTokensPendingRemoval = [];
      clearRememberedCredits();
      if (creditsRememberCheckbox) creditsRememberCheckbox.checked = false;
      if (creditsPasteInput) creditsPasteInput.value = "";
      if (creditsParseErrorEl) {
        creditsParseErrorEl.textContent = "";
        hide(creditsParseErrorEl);
      }
      if (creditUsedWarning) hide(creditUsedWarning);
      refreshCreditsUi();
      updateUpgradeBanner();
    });
  }

  const showCreditUsedHalt = (
    failedTokens: readonly string[],
    resumeState: PausedUploadState | null
  ) => {
    creditUsedTokensPendingRemoval = failedTokens.slice();
    creditUsedResumeState = resumeState;
    if (resumeState) {
      pausedUpload = resumeState;
      activeDropId = resumeState.dropId;
    }
    hide(cancelBtn);
    hide(sendError);
    if (creditUsedWarning) {
      show(creditUsedWarning);
    }
  };

  if (creditUsedSkipBtn) {
    creditUsedSkipBtn.addEventListener("click", () => {
      if (creditUsedTokensPendingRemoval.length > 0) {
        removeCreditsFromWallet(creditUsedTokensPendingRemoval);
        creditUsedTokensPendingRemoval = [];
      }
      if (creditUsedWarning) {
        hide(creditUsedWarning);
      }
      const toResume = creditUsedResumeState;
      creditUsedResumeState = null;
      if (toResume) {
        pausedUpload = toResume;
        void resumePausedUpload();
      } else {
        setFormLocked(false);
      }
    });
  }

  if (creditUsedCancelBtn) {
    creditUsedCancelBtn.addEventListener("click", () => {
      creditUsedTokensPendingRemoval = [];
      if (creditUsedResumeState) {
        pausedUpload = creditUsedResumeState;
        creditUsedResumeState = null;
        void cancelPausedUpload();
      } else {
        if (creditUsedWarning) hide(creditUsedWarning);
        hide(progressWrap);
        hide(sendWarning);
        setFormLocked(false);
      }
    });
  }

  const stopExpiryCountdown = () => {
    if (expiryCountdownTimer !== null) {
      clearInterval(expiryCountdownTimer);
      expiryCountdownTimer = null;
    }
  };

  const startExpiryCountdown = (expiresAtIso: string | null) => {
    stopExpiryCountdown();
    if (!expiresAtIso) return;
    expiryCountdownTimer = setInterval(() => {
      const formatted = formatExpiryRelative(expiresAtIso);
      if (receiptExpiresEl && !uploadResult.classList.contains("hidden")) {
        receiptExpiresEl.textContent = formatted.text;
        if (formatted.title) {
          receiptExpiresEl.title = formatted.title;
        }
      }
      const sendWarnExpiry = document.getElementById("send-warning-expiry");
      const sendWarnBox = document.getElementById("send-warning");
      if (sendWarnExpiry && sendWarnBox && !sendWarnBox.hidden) {
        sendWarnExpiry.textContent = formatted.text;
      }
    }, 30_000);
  };

  const updateTextCounter = () => {
    if (!textCounterEl || !secretTextarea) return;
    const text = secretTextarea.value;
    const bytes = new TextEncoder().encode(text).length;
    textCounterEl.textContent = t("send.text.counter", {
      chars: text.length,
      size: formatBytes(bytes),
    });
  };
  updateTextCounter();

  const showSendError = (title: string, detail: string, code?: string) => {
    sendErrorTitle.textContent = title;
    renderTextWithAccentHash(sendErrorDetail, detail);
    if (sendErrorCode) {
      if (code) {
        sendErrorCode.textContent = code;
        show(sendErrorCode);
      } else {
        sendErrorCode.textContent = "";
        hide(sendErrorCode);
      }
    }
    show(sendError);
  };

  const populateTtlOptions = (maxSecs: number) => {
    if (!ttlSelector) return;
    const prevValue = ttlSelector.value;
    while (ttlSelector.options.length > 1) {
      ttlSelector.remove(1);
    }
    const candidates: Array<[number, number]> = [
      [7, 604_800],
      [30, 2_592_000],
      [90, 7_776_000],
    ];
    for (const [days, secs] of candidates) {
      if (secs <= maxSecs) {
        const opt = document.createElement("option");
        opt.value = String(secs);
        opt.textContent = t("send.ttl.days", { n: days });
        ttlSelector.appendChild(opt);
      }
    }
    ttlSelector.value = prevValue;
  };

  const refreshLicensePlaceholders = () => {
    const caps = currentCapabilities;
    const showLicense =
      caps.require_license || caps.licensed_max_ttl_secs > caps.free_max_ttl_secs;
    if (showLicense && licenseInput) {
      licenseInput.placeholder = caps.require_license
        ? t("send.license.placeholder.required")
        : t("send.license.placeholder.optional");
    }
    if (
      showLicense ||
      caps.credits_enabled ||
      caps.licensed_max_ttl_secs > caps.free_max_ttl_secs
    ) {
      populateTtlOptions(caps.licensed_max_ttl_secs);
    }
  };

  onLangChangeCallbacks.push(() => {
    refreshLicensePlaceholders();
    if (sendPasswordInput && sendPasswordToggle) {
      const isText = sendPasswordInput.type === "text";
      sendPasswordToggle.textContent = isText
        ? t("send.password.toggle.hide")
        : t("send.password.toggle.show");
      sendPasswordToggle.setAttribute(
        "aria-label",
        isText
          ? t("send.password.toggle.hide_aria")
          : t("send.password.toggle.show_aria")
      );
    }
    const sendWarnBox = document.getElementById("send-warning");
    if (sendWarnBox && !sendWarnBox.hidden) {
      showSendWarning(lastDropExpiresAt);
    }
    if (receiptExpiresEl && lastDropExpiresAt) {
      receiptExpiresEl.textContent = formatExpiryRelative(lastDropExpiresAt).text;
    }
    if (receiptFileEl && !uploadResult.classList.contains("hidden")) {
      if (lastReceiptBundleCount !== null) {
        receiptFileEl.textContent = t("send.receipt.bundle", {
          count: lastReceiptBundleCount,
        });
      } else if (lastReceiptFileName === null) {
        receiptFileEl.textContent = t("send.receipt.unnamed");
      }
    }
    if (toggleQrBtn && qrWrapEl) {
      const qrHidden = qrWrapEl.classList.contains("hidden");
      toggleQrBtn.dataset.i18n = qrHidden
        ? "send.success.show_qr"
        : "send.success.hide_qr";
      toggleQrBtn.textContent = t(
        qrHidden ? "send.success.show_qr" : "send.success.hide_qr"
      );
    }
    if (dicewareEntropyEl && lastDicewareEntropyBits !== null) {
      dicewareEntropyEl.textContent = t("send.diceware.entropy", {
        bits: lastDicewareEntropyBits,
      });
    }
    if (selectedFiles.length > 1) {
      renderSelectedFiles();
    }
    updateTextCounter();
    renderMultifileNotice();
    refreshCreditsUi();
    updateUpgradeBanner();
    if (paymentModal && !paymentModal.classList.contains("hidden")) {
      renderPaymentTiers();
    }
  });

  if (licenseInput && ttlSection && ttlSelector) {
    licenseInput.addEventListener("input", () => {
      refreshCreditsUi();
      updateUpgradeBanner();
    });
    ttlSelector.addEventListener("change", () => {
      const parsed = Number.parseInt(ttlSelector.value, 10);
      currentTtlSecs = Number.isFinite(parsed) && parsed > 0 ? parsed : undefined;
      refreshCreditsUi();
      updateUpgradeBanner();
    });
  }

  void client.getCapabilities().then((caps) => {
    currentCapabilities = caps;
    const paymentActive = Boolean(caps.payment_enabled && caps.payment_url);
    const showLicense =
      caps.require_license ||
      caps.licensed_max_ttl_secs > caps.free_max_ttl_secs ||
      paymentActive;
    if (licenseSection) {
      licenseSection.hidden = !showLicense;
    }
    if (headerUpgradeBtn) {
      if (paymentActive) show(headerUpgradeBtn);
      else hide(headerUpgradeBtn);
    }
    refreshLicensePlaceholders();
    refreshCreditsUi();
    if (tabAdmin) {
      if (caps.admin_enabled) {
        show(tabAdmin);
      } else {
        hide(tabAdmin);
      }
    }
    if (paymentActive && caps.payment_url && isSameOriginPaymentPath(caps.payment_url)) {
      const paymentPath = caps.payment_url;
      void client
        .getPaymentTiers(paymentPath)
        .then((data) => {
          paymentTiers = data.tiers;
          updateUpgradeBanner();
        })
        .catch(() => {
          // Non-fatal: tiers will be fetched on demand when user opens modal.
        });
      if (pendingBuyClaim) {
        const claim = pendingBuyClaim;
        pendingBuyClaim = null;
        openPaymentClaimFlow(claim, paymentPath);
      }
    } else {
      pendingBuyClaim = null;
    }
    updateUpgradeBanner();
  });

  window.addEventListener("hashchange", () => {
    const claim = parseBuyClaimFragment(location.hash);
    if (!claim) return;
    history.replaceState(null, "", location.pathname || "/");
    const paymentPath = currentCapabilities.payment_url;
    if (
      currentCapabilities.payment_enabled &&
      paymentPath &&
      isSameOriginPaymentPath(paymentPath)
    ) {
      openPaymentClaimFlow(claim, paymentPath);
    } else {
      pendingBuyClaim = claim;
    }
  });

  // Admin panel is English-only (operator-facing).
  const showAdminError = (title: string, detail: string, showReenter = false) => {
    const errBox = document.getElementById("admin-error");
    const errTitle = document.getElementById("admin-error-title");
    const errDetail = document.getElementById("admin-error-detail");
    const reenterBtn = document.getElementById("admin-reenter-token-btn");
    if (errBox && errTitle && errDetail) {
      errTitle.textContent = title;
      errDetail.textContent = detail;
      show(errBox);
    }
    if (reenterBtn) {
      if (showReenter && currentCapabilities.admin_auth_required) {
        show(reenterBtn);
      } else {
        hide(reenterBtn);
      }
    }
  };

  const hideAdminError = () => {
    const errBox = document.getElementById("admin-error");
    const reenterBtn = document.getElementById("admin-reenter-token-btn");
    if (errBox) hide(errBox);
    if (reenterBtn) hide(reenterBtn);
  };

  const adminAuthCard = document.getElementById("admin-auth-card");
  const adminAuthForm = document.getElementById(
    "admin-auth-form"
  ) as HTMLFormElement | null;
  const adminTokenInput = document.getElementById(
    "admin-token-input"
  ) as HTMLInputElement | null;
  const adminLockBtn = document.getElementById(
    "admin-lock-btn"
  ) as HTMLButtonElement | null;

  const updateAdminAuthUi = () => {
    const needsPrompt =
      currentCapabilities.admin_auth_required && adminToken === null;
    if (adminAuthCard) {
      if (needsPrompt) {
        show(adminAuthCard);
      } else {
        hide(adminAuthCard);
      }
    }
    if (adminLockBtn) {
      if (currentCapabilities.admin_auth_required && adminToken !== null) {
        show(adminLockBtn);
      } else {
        hide(adminLockBtn);
      }
    }
  };

  const clearAdminToken = () => {
    adminToken = null;
    if (adminTokenInput) {
      adminTokenInput.value = "";
    }
    const grid = document.getElementById("admin-status-grid");
    if (grid) grid.textContent = "";
    const tbody = document.getElementById("admin-drops-tbody");
    if (tbody) tbody.textContent = "";
    const blobEl = document.getElementById(
      "admin-issue-blob"
    ) as HTMLInputElement | null;
    if (blobEl) blobEl.value = "";
    const issueRes = document.getElementById("admin-issue-result");
    if (issueRes) hide(issueRes);
    updateAdminAuthUi();
  };

  const handleAdminMutationError = (err: unknown) => {
    if (err instanceof RelayHttpError) {
      if (err.status === 401 || err.status === 403) {
        clearAdminToken();
        showAdminError(err.code, err.message, true);
      } else {
        showAdminError(err.code, err.message, false);
      }
    } else {
      const msg = err instanceof Error ? err.message : String(err);
      showAdminError("Network error", `Network error: ${msg}`, false);
    }
  };

  const populateAdminStatus = (status: AdminStatusData) => {
    const grid = document.getElementById("admin-status-grid");
    if (!grid) return;
    grid.textContent = "";
    const items: Array<[string, string]> = [
      ["Version", status.build.version],
      ["Port", String(status.port)],
      ["Uptime", formatUptime(status.uptime_secs)],
      [
        "Drops",
        `${status.drops.total} (${status.drops.ready} ready / ${status.drops.claimed} claimed / ${status.drops.uploading} uploading)`,
      ],
      [
        "Storage",
        `${formatBytes(status.storage.used_bytes)} / ${
          status.storage.max_bytes > 0 ? formatBytes(status.storage.max_bytes) : "unlimited"
        }`,
      ],
    ];
    for (const [label, value] of items) {
      const wrap = document.createElement("div");
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      dd.textContent = value;
      wrap.appendChild(dt);
      wrap.appendChild(dd);
      grid.appendChild(wrap);
    }
  };

  const populateAdminKeypair = (licCfg: AdminLicenseConfig) => {
    const unconf = document.getElementById("admin-keypair-unconfigured");
    const conf = document.getElementById("admin-keypair-configured");
    const pubInput = document.getElementById("admin-pubkey-input") as HTMLInputElement | null;
    if (!unconf || !conf || !pubInput) return;
    if (licCfg.configured && licCfg.pubkey) {
      hide(unconf);
      pubInput.value = licCfg.pubkey;
      show(conf);
    } else {
      hide(conf);
      pubInput.value = "";
      show(unconf);
    }
  };

  const populateAdminIssueForm = (licCfg: AdminLicenseConfig) => {
    const submitBtn = document.getElementById("admin-issue-submit-btn") as HTMLButtonElement | null;
    if (submitBtn) {
      submitBtn.disabled = !licCfg.configured;
    }
  };

  const populateAdminConfig = (licCfg: AdminLicenseConfig) => {
    const reqCb = document.getElementById("admin-config-require-license") as HTMLInputElement | null;
    const ttlInput = document.getElementById("admin-config-licensed-ttl") as HTMLInputElement | null;
    if (reqCb) reqCb.checked = licCfg.require_license;
    if (ttlInput) ttlInput.value = String(licCfg.licensed_max_ttl_secs);
  };

  const populateAdminDrops = (drops: AdminDropItem[]) => {
    const tbody = document.getElementById("admin-drops-tbody");
    if (!tbody) return;
    tbody.textContent = "";
    if (drops.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.textContent = "No active drops.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const d of drops) {
      const tr = document.createElement("tr");
      const tdId = document.createElement("td");
      tdId.textContent = formatAdminDropId(d.db_key);
      tdId.title = d.db_key;
      const tdState = document.createElement("td");
      tdState.textContent = d.state;
      const tdSize = document.createElement("td");
      tdSize.textContent = formatBytes(d.total_bytes);
      const tdExp = document.createElement("td");
      tdExp.textContent = d.expires_at;
      const tdAct = document.createElement("td");
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn--danger btn--tiny";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", async () => {
        if (!window.confirm(`Delete drop ${formatAdminDropId(d.db_key)}?`)) {
          return;
        }
        hideAdminError();
        try {
          await client.adminDeleteDrop(d.db_key, adminToken);
          await refreshAdminPanel();
        } catch (err) {
          handleAdminMutationError(err);
        }
      });
      tdAct.appendChild(delBtn);
      tr.appendChild(tdId);
      tr.appendChild(tdState);
      tr.appendChild(tdSize);
      tr.appendChild(tdExp);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    }
  };

  const refreshAdminPanel = async (): Promise<boolean> => {
    hideAdminError();
    try {
      const [status, dropsResp] = await Promise.all([
        client.getAdminStatus(adminToken),
        client.adminDrops(adminToken),
      ]);
      populateAdminStatus(status);
      populateAdminKeypair(status.license_config);
      populateAdminIssueForm(status.license_config);
      populateAdminConfig(status.license_config);
      populateAdminDrops(dropsResp.drops);
      return true;
    } catch (err) {
      if (err instanceof RelayHttpError && (err.status === 401 || err.status === 403)) {
        clearAdminToken();
        showAdminError(err.code, err.message, true);
      } else if (err instanceof RelayHttpError) {
        showAdminError(err.code, err.message, false);
      } else {
        const msg = err instanceof Error ? err.message : String(err);
        showAdminError("Network error", `Could not reach relay: ${msg}`, false);
      }
      return false;
    }
  };

  let lastSentPassword: string | null = null;
  const clearLastSentPassword = () => {
    lastSentPassword = null;
    if (sendPasswordWarning) {
      hide(sendPasswordWarning);
    }
    if (multiPasswordWarning) {
      hide(multiPasswordWarning);
    }
  };

  const leaveSpaReceiveView = () => {
    if (receiveView && !receiveView.classList.contains("hidden")) {
      receiveViewAbort?.abort();
      receiveViewAbort = null;
      activeReceiveLangRefresh = null;
      hide(receiveView);
      if (location.pathname !== "/") {
        history.replaceState(null, "", "/");
      }
    }
  };

  let revokeConfirmTimer: ReturnType<typeof setTimeout> | null = null;
  let revokePendingConfirm = false;

  const clearRevokeConfirm = () => {
    if (revokeConfirmTimer !== null) {
      clearTimeout(revokeConfirmTimer);
      revokeConfirmTimer = null;
    }
    revokePendingConfirm = false;
    if (revokeDropBtn) {
      revokeDropBtn.dataset.i18n = "send.success.revoke_btn";
      revokeDropBtn.textContent = t("send.success.revoke_btn");
    }
  };

  if (tabAdmin && adminView) {
    tabAdmin.addEventListener("click", async () => {
      clearRevokeConfirm();
      closePaymentModal();
      leaveSpaReceiveView();
      if (receiveLinkInput) receiveLinkInput.value = "";
      stopExpiryCountdown();
      clearLastSentPassword();
      setActiveTab("admin");
      hide(sendView);
      hide(receiveInfoView);
      if (receiveView) hide(receiveView);
      show(adminView);
      hideAdminError();
      updateAdminAuthUi();
      if (currentCapabilities.admin_auth_required && adminToken === null) {
        adminTokenInput?.focus();
        return;
      }
      await refreshAdminPanel();
    });

    if (adminAuthForm && adminTokenInput) {
      adminAuthForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const entered = adminTokenInput.value.trim();
        adminTokenInput.value = "";
        if (!entered) {
          return;
        }
        adminToken = entered;
        updateAdminAuthUi();
        await refreshAdminPanel();
      });
    }

    if (adminLockBtn) {
      adminLockBtn.addEventListener("click", () => {
        clearAdminToken();
        hideAdminError();
        adminTokenInput?.focus();
      });
    }

    const reenterTokenBtn = document.getElementById(
      "admin-reenter-token-btn"
    ) as HTMLButtonElement | null;
    if (reenterTokenBtn) {
      reenterTokenBtn.addEventListener("click", () => {
        clearAdminToken();
        adminTokenInput?.focus();
      });
    }

    const keygenBtn = document.getElementById("admin-keygen-btn") as HTMLButtonElement | null;
    const regenBtn = document.getElementById("admin-regenerate-btn") as HTMLButtonElement | null;
    const copyPubBtn = document.getElementById("admin-copy-pubkey-btn") as HTMLButtonElement | null;
    const pubInput = document.getElementById("admin-pubkey-input") as HTMLInputElement | null;
    const copyBlobBtn = document.getElementById("admin-copy-blob-btn") as HTMLButtonElement | null;
    const blobInput = document.getElementById("admin-issue-blob") as HTMLInputElement | null;
    const issueForm = document.getElementById("admin-issue-form") as HTMLFormElement | null;
    const issueResult = document.getElementById("admin-issue-result");
    const configSaveBtn = document.getElementById("admin-config-save-btn") as HTMLButtonElement | null;
    const configSavedMsg = document.getElementById("admin-config-saved");

    if (keygenBtn) {
      keygenBtn.addEventListener("click", async () => {
        hideAdminError();
        try {
          await client.adminKeygen(adminToken);
          await refreshAdminPanel();
        } catch (err) {
          handleAdminMutationError(err);
        }
      });
    }

    if (regenBtn) {
      regenBtn.addEventListener("click", async () => {
        if (
          !window.confirm(
            "Regenerate keypair? All previously issued licenses will become invalid."
          )
        ) {
          return;
        }
        hideAdminError();
        try {
          await client.adminKeygen(adminToken);
          await refreshAdminPanel();
        } catch (err) {
          handleAdminMutationError(err);
        }
      });
    }

    if (copyPubBtn && pubInput) {
      copyPubBtn.addEventListener("click", () => {
        void copyWithFeedback(pubInput.value, copyPubBtn, pubInput);
      });
    }

    if (copyBlobBtn && blobInput) {
      copyBlobBtn.addEventListener("click", () => {
        void copyWithFeedback(blobInput.value, copyBlobBtn, blobInput);
      });
    }

    if (issueForm && blobInput && issueResult) {
      issueForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        hideAdminError();
        const tier =
          (document.getElementById("admin-issue-tier") as HTMLInputElement | null)?.value.trim() ||
          "pro";
        const maxTtlSecs = Number.parseInt(
          (document.getElementById("admin-issue-ttl") as HTMLSelectElement | null)?.value ||
            "7776000",
          10
        );
        const maxDropBytes = Number.parseInt(
          (document.getElementById("admin-issue-maxbytes") as HTMLInputElement | null)?.value ||
            "26843545600",
          10
        );
        const validDays = Number.parseInt(
          (document.getElementById("admin-issue-valid") as HTMLInputElement | null)?.value || "30",
          10
        );
        try {
          const res = await client.adminIssue(
            {
              tier,
              max_ttl_secs: maxTtlSecs,
              max_drop_bytes: maxDropBytes,
              valid_days: validDays,
              max_uses: 1,
            },
            adminToken
          );
          blobInput.value = res.blob;
          show(issueResult);
        } catch (err) {
          handleAdminMutationError(err);
        }
      });
    }

    if (configSaveBtn) {
      configSaveBtn.addEventListener("click", async () => {
        hideAdminError();
        if (configSavedMsg) hide(configSavedMsg);
        const reqLic = Boolean(
          (document.getElementById("admin-config-require-license") as HTMLInputElement | null)
            ?.checked
        );
        const licTtl = Number.parseInt(
          (document.getElementById("admin-config-licensed-ttl") as HTMLInputElement | null)
            ?.value || "7776000",
          10
        );
        try {
          await client.adminConfig(
            {
              require_license: reqLic,
              licensed_max_ttl_secs: licTtl,
            },
            adminToken
          );
          if (configSavedMsg) show(configSavedMsg);
          await refreshAdminPanel();
        } catch (err) {
          handleAdminMutationError(err);
        }
      });
    }
  }

  setActiveTab("send");
  show(sendView);

  tabSend.addEventListener("click", () => {
    leaveSpaReceiveView();
    if (receiveLinkInput) receiveLinkInput.value = "";
    clearAdminToken();
    setActiveTab("send");
    hide(receiveInfoView);
    if (adminView) hide(adminView);
    show(sendView);
  });

  tabReceive.addEventListener("click", () => {
    clearRevokeConfirm();
    closePaymentModal();
    leaveSpaReceiveView();
    stopExpiryCountdown();
    clearAdminToken();
    clearLastSentPassword();
    setActiveTab("receive");
    hide(sendView);
    if (adminView) hide(adminView);
    if (receiveLinkError) {
      receiveLinkError.textContent = "";
      hide(receiveLinkError);
    }
    show(receiveInfoView);
  });

  backToSendBtn.addEventListener("click", () => {
    leaveSpaReceiveView();
    if (receiveLinkInput) receiveLinkInput.value = "";
    clearAdminToken();
    setActiveTab("send");
    hide(receiveInfoView);
    if (adminView) hide(adminView);
    show(sendView);
  });

  if (receiveLinkForm && receiveLinkInput) {
    receiveLinkForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      if (receiveLinkError) {
        receiveLinkError.textContent = "";
        hide(receiveLinkError);
      }
      const raw = receiveLinkInput.value.trim();
      // Clear input immediately so no #key fragment lingers in DOM state.
      receiveLinkInput.value = "";
      if (!raw) {
        if (receiveLinkError) {
          receiveLinkError.textContent = t("receive_info.error.invalid");
          show(receiveLinkError);
        }
        return;
      }
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(raw);
      } catch {
        if (receiveLinkError) {
          receiveLinkError.textContent = t("receive_info.error.invalid");
          show(receiveLinkError);
        }
        return;
      }
      if (
        (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") ||
        parsedUrl.origin !== window.location.origin
      ) {
        if (receiveLinkError) {
          receiveLinkError.textContent = t("receive_info.error.cross_origin");
          show(receiveLinkError);
        }
        return;
      }
      const parsedLink = parseFragment(parsedUrl.pathname, parsedUrl.hash);
      if (parsedLink.ok) {
        if (parsedLink.key.kind === "unprotected") {
          zeroize(parsedLink.key.dek);
        } else {
          zeroize(parsedLink.key.salt);
          zeroize(parsedLink.key.wrappedDek);
        }
      }
      if (!parsedUrl.pathname.startsWith("/d/") || !parsedLink.ok) {
        if (receiveLinkError) {
          receiveLinkError.textContent = parsedLink.ok
            ? t("receive_info.error.invalid")
            : parsedLink.error;
          show(receiveLinkError);
        }
        return;
      }
      // Strip fragment before transitioning to receive view; never auto-claim.
      history.replaceState(null, "", parsedUrl.pathname);
      clearRevokeConfirm();
      stopExpiryCountdown();
      clearAdminToken();
      clearLastSentPassword();
      hide(receiveInfoView);
      hide(sendView);
      if (adminView) hide(adminView);
      initReceiveView(client, {
        pathname: parsedUrl.pathname,
        hash: parsedUrl.hash,
      });
    });
  }

  let selectedFiles: File[] = [];
  let abortController: AbortController | null = null;

  // Opt-in passbook auto-load: only reads "nulldrop_passbook_v1" if previously opted in.
  const initialRemembered = loadRememberedCredits();
  if (initialRemembered) {
    if (creditsRememberCheckbox) {
      creditsRememberCheckbox.checked = true;
    }
    mergeIntoWallet(
      initialRemembered.credits,
      initialRemembered.epochCerts,
      false
    );
  }
  let activeDropId: string | null = null;
  let lastDropId: string | null = null;
  let lastShareUrl: string | null = null;
  let lastQrSvg: string | null = null;
  let pausedUpload: PausedUploadState | null = null;
  let onlineResumeHandler: (() => void) | null = null;
  let lastMultiShareUrls: string[] = [];

  const renderMultifileNotice = () => {
    if (!multiFileNoticeEl) return;
    if (activeMultiFileNotice === "cap") {
      multiFileNoticeEl.textContent = t("send.multifile.cap_notice", {
        max: MAX_WEB_MULTI_FILES,
      });
      show(multiFileNoticeEl);
    } else {
      multiFileNoticeEl.textContent = "";
      hide(multiFileNoticeEl);
    }
  };

  const setFormLocked = (locked: boolean) => {
    isFormLocked = locked;
    sendBtn.disabled =
      locked || (sendMode === "file" && selectedFiles.length === 0);
    fileInput.disabled = locked;
    fileRemoveBtn.disabled = locked;
    if (modeFileBtn) modeFileBtn.disabled = locked;
    if (modeTextBtn) modeTextBtn.disabled = locked;
    if (secretTextarea) secretTextarea.disabled = locked;
    if (textNameInput) textNameInput.disabled = locked;
    if (sendPasswordInput) sendPasswordInput.disabled = locked;
    if (sendPasswordToggle) sendPasswordToggle.disabled = locked;
    if (dicewareGenerateBtn) dicewareGenerateBtn.disabled = locked;
    if (omitFilenameCheckbox) omitFilenameCheckbox.disabled = locked;
    if (ttlSelector) ttlSelector.disabled = locked;
    if (creditsClearBtn) creditsClearBtn.disabled = locked;
    if (buyCreditsBtn) buyCreditsBtn.disabled = locked;
    const addMoreBtn = document.getElementById(
      "file-add-more-btn"
    ) as HTMLButtonElement | null;
    if (addMoreBtn) addMoreBtn.disabled = locked;
    const clearAllBtn = document.getElementById(
      "file-clear-all-btn"
    ) as HTMLButtonElement | null;
    if (clearAllBtn) clearAllBtn.disabled = locked;
    if (locked) {
      dropZone.classList.add("drop-zone--disabled");
      dropZone.setAttribute("aria-disabled", "true");
    } else {
      dropZone.classList.remove("drop-zone--disabled");
      dropZone.removeAttribute("aria-disabled");
    }
    refreshCreditsUi();
  };

  const detachOnlineListener = () => {
    if (onlineResumeHandler) {
      window.removeEventListener("online", onlineResumeHandler);
      onlineResumeHandler = null;
    }
  };

  const setSendMode = (mode: "file" | "text") => {
    sendMode = mode;
    hide(sendError);
    const isText = mode === "text";
    if (modeFileBtn) {
      modeFileBtn.classList.toggle("tab--active", !isText);
      modeFileBtn.setAttribute("aria-selected", String(!isText));
    }
    if (modeTextBtn) {
      modeTextBtn.classList.toggle("tab--active", isText);
      modeTextBtn.setAttribute("aria-selected", String(isText));
    }
    if (isText) {
      hide(dropZone);
      hide(fileChip);
      if (fileListEl) hide(fileListEl);
      if (textModeSection) show(textModeSection);
      updateTextCounter();
      sendBtn.disabled = false;
      refreshCreditsUi();
      updateUpgradeBanner();
    } else {
      if (textModeSection) hide(textModeSection);
      show(dropZone);
      renderSelectedFiles();
    }
  };

  if (modeFileBtn) {
    modeFileBtn.addEventListener("click", () => setSendMode("file"));
  }
  if (modeTextBtn) {
    modeTextBtn.addEventListener("click", () => setSendMode("text"));
  }

  if (secretTextarea) {
    secretTextarea.addEventListener("input", () => {
      updateTextCounter();
      refreshCreditsUi();
    });
    secretTextarea.addEventListener("keydown", (ev: KeyboardEvent) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter" && !sendBtn.disabled) {
        ev.preventDefault();
        sendBtn.click();
      }
    });
  }

  if (sendPasswordInput) {
    sendPasswordInput.addEventListener("keydown", (ev: KeyboardEvent) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter" && !sendBtn.disabled) {
        ev.preventDefault();
        sendBtn.click();
      }
    });
  }

  if (dicewareGenerateBtn && dicewareOutput && dicewarePassphraseEl) {
    dicewareGenerateBtn.addEventListener("click", () => {
      const { passphrase, entropyBits } = generatePassphrase(5);
      lastDicewareEntropyBits = entropyBits;
      dicewarePassphraseEl.textContent = passphrase;
      if (sendPasswordInput) {
        sendPasswordInput.value = passphrase;
      }
      if (dicewareEntropyEl) {
        dicewareEntropyEl.textContent = t("send.diceware.entropy", {
          bits: entropyBits,
        });
      }
      show(dicewareOutput);
    });
  }

  if (dicewareCopyBtn && dicewarePassphraseEl) {
    dicewareCopyBtn.addEventListener("click", () => {
      const phrase = dicewarePassphraseEl.textContent ?? "";
      if (!phrase) return;
      void copyWithFeedback(phrase, dicewareCopyBtn);
    });
  }

  if (sendPasswordInput && sendPasswordToggle) {
    sendPasswordToggle.addEventListener("click", () => {
      const revealing = sendPasswordInput.type === "password";
      sendPasswordInput.type = revealing ? "text" : "password";
      sendPasswordToggle.textContent = revealing
        ? t("send.password.toggle.hide")
        : t("send.password.toggle.show");
      sendPasswordToggle.setAttribute(
        "aria-label",
        revealing
          ? t("send.password.toggle.hide_aria")
          : t("send.password.toggle.show_aria")
      );
    });
  }

  if (sendCopyPasswordBtn) {
    sendCopyPasswordBtn.addEventListener("click", () => {
      if (!lastSentPassword) return;
      void copyWithFeedback(lastSentPassword, sendCopyPasswordBtn);
    });
  }

  if (multiCopyPasswordBtn) {
    multiCopyPasswordBtn.addEventListener("click", () => {
      if (!lastSentPassword) return;
      void copyWithFeedback(lastSentPassword, multiCopyPasswordBtn);
    });
  }

  const renderSelectedFiles = () => {
    if (selectedFiles.length === 0) {
      fileInput.value = "";
      fileChipName.textContent = "";
      fileChipSize.textContent = "";
      hide(fileChip);
      if (fileListEl) {
        fileListEl.textContent = "";
        hide(fileListEl);
      }
      sendBtn.disabled = true;
      refreshCreditsUi();
      updateUpgradeBanner();
      return;
    }
    if (selectedFiles.length === 1) {
      const file = selectedFiles[0];
      fileChipName.textContent = file.name;
      fileChipSize.textContent = formatBytes(file.size);
      show(fileChip);
      if (fileListEl) {
        fileListEl.textContent = "";
        hide(fileListEl);
      }
      sendBtn.disabled = false;
      refreshCreditsUi();
      updateUpgradeBanner();
      return;
    }
    // 2+ files: hide single #file-chip, render #file-list
    hide(fileChip);
    if (fileListEl) {
      fileListEl.textContent = "";
      const totalBytes = selectedFiles.reduce((acc, f) => acc + f.size, 0);
      const header = document.createElement("div");
      header.className = "file-list__header";

      const summary = document.createElement("span");
      summary.className = "file-list__summary";
      summary.textContent = `${t("send.multifile.label", {
        count: selectedFiles.length,
      })}, ${t("send.multifile.total", { size: formatBytes(totalBytes) })}`;

      const listActions = document.createElement("div");
      listActions.className = "file-list__actions";

      const addMoreBtn = document.createElement("button");
      addMoreBtn.id = "file-add-more-btn";
      addMoreBtn.type = "button";
      addMoreBtn.className = "btn btn--ghost btn--tiny";
      addMoreBtn.disabled = fileInput.disabled;
      addMoreBtn.dataset.i18n = "send.multifile.add_more";
      addMoreBtn.textContent = t("send.multifile.add_more");
      addMoreBtn.addEventListener("click", () => {
        if (fileInput.disabled) return;
        appendOnNextFilePick = true;
        fileInput.value = "";
        fileInput.click();
      });

      const clearAllBtn = document.createElement("button");
      clearAllBtn.id = "file-clear-all-btn";
      clearAllBtn.type = "button";
      clearAllBtn.className = "btn btn--ghost btn--tiny";
      clearAllBtn.disabled = fileInput.disabled;
      clearAllBtn.dataset.i18n = "send.multifile.clear_all";
      clearAllBtn.textContent = t("send.multifile.clear_all");
      clearAllBtn.addEventListener("click", () => {
        if (fileInput.disabled) return;
        setSelectedFiles([]);
      });

      listActions.appendChild(addMoreBtn);
      listActions.appendChild(clearAllBtn);
      header.appendChild(summary);
      header.appendChild(listActions);
      fileListEl.appendChild(header);

      selectedFiles.forEach((file, idx) => {
        const row = document.createElement("div");
        row.className = "file-list__item";
        const info = document.createElement("div");
        info.className = "file-chip__info";
        const indexEl = document.createElement("span");
        indexEl.className = "file-chip__index";
        indexEl.textContent = String(idx + 1).padStart(2, "0");
        const nameEl = document.createElement("span");
        nameEl.className = "file-chip__name";
        nameEl.textContent = file.name;
        const sizeEl = document.createElement("span");
        sizeEl.className = "file-chip__size";
        sizeEl.textContent = formatBytes(file.size);
        info.appendChild(indexEl);
        info.appendChild(nameEl);
        info.appendChild(sizeEl);

        const rmBtn = document.createElement("button");
        rmBtn.type = "button";
        rmBtn.className = "file-chip__remove";
        rmBtn.dataset.i18nAriaLabel = "send.multifile.remove";
        rmBtn.setAttribute("aria-label", t("send.multifile.remove"));
        rmBtn.textContent = "×";
        rmBtn.addEventListener("click", () => {
          if (fileInput.disabled) return;
          const next = selectedFiles.filter((_, i) => i !== idx);
          setSelectedFiles(next);
        });

        row.appendChild(info);
        row.appendChild(rmBtn);
        fileListEl.appendChild(row);
      });
      show(fileListEl);
    }
    sendBtn.disabled = false;
    refreshCreditsUi();
    updateUpgradeBanner();
  };

  const setSelectedFiles = (
    rawFiles: readonly File[],
    forcedNotice?: "cap"
  ) => {
    const res = selectFilesWithRules(rawFiles, false);
    selectedFiles = res.files;
    hide(sendError);
    if (res.capped || forcedNotice === "cap") {
      activeMultiFileNotice = "cap";
    } else {
      activeMultiFileNotice = null;
    }
    renderMultifileNotice();
    renderSelectedFiles();
  };

  dropZone.addEventListener("click", () => {
    if (!fileInput.disabled) {
      appendOnNextFilePick = false;
      fileInput.click();
    }
  });

  dropZone.addEventListener("keydown", (ev: KeyboardEvent) => {
    if ((ev.key === "Enter" || ev.key === " ") && !fileInput.disabled) {
      ev.preventDefault();
      appendOnNextFilePick = false;
      fileInput.click();
    }
  });

  let dragDepth = 0;
  const showDropOverlay = () => {
    if (!windowDropOverlay) return;
    show(windowDropOverlay);
    windowDropOverlay.setAttribute("aria-hidden", "false");
  };
  const hideDropOverlay = () => {
    if (!windowDropOverlay) return;
    hide(windowDropOverlay);
    windowDropOverlay.setAttribute("aria-hidden", "true");
  };
  const canAcceptFileDrop = () =>
    !sendView.classList.contains("hidden") && !fileInput.disabled;
  const hasFileDragTypes = (ev: DragEvent): boolean =>
    Boolean(ev.dataTransfer && Array.from(ev.dataTransfer.types).includes("Files"));

  const handleIncomingFiles = (incoming: File[], append = false) => {
    const passbookFiles: File[] = [];
    const payloadFiles: File[] = [];
    for (const f of incoming) {
      if (f.name.toLowerCase().endsWith(".ndcredits")) {
        passbookFiles.push(f);
      } else {
        payloadFiles.push(f);
      }
    }
    if (passbookFiles.length > 0) {
      if (licenseInput && licenseInput.value.trim().length > 0) {
        if (creditsParseErrorEl) {
          creditsParseErrorEl.textContent = t(
            "send.credits.mutual_exclusion_license"
          );
          show(creditsParseErrorEl);
        }
      } else {
        void (async () => {
          let loadedAny = false;
          for (const pf of passbookFiles) {
            try {
              const text = await pf.text();
              const parsed = parsePassbook(text);
              if (parsed.credits.length > 0) {
                creditsFileHandle = null;
                mergeIntoWallet(parsed.credits, parsed.epochCerts, false);
                loadedAny = true;
              }
            } catch {
              // Handled below if nothing loaded
            }
          }
          if (!loadedAny && creditsParseErrorEl) {
            creditsParseErrorEl.textContent = t("send.credits.parse_error");
            show(creditsParseErrorEl);
          }
        })();
      }
    }
    if (payloadFiles.length > 0) {
      if (sendMode !== "file") {
        setSendMode("file");
      }
      setSelectedFiles(append ? [...selectedFiles, ...payloadFiles] : payloadFiles);
    } else if (!append && passbookFiles.length === 0) {
      setSelectedFiles([]);
    }
  };

  if (typeof window.addEventListener === "function") {
    window.addEventListener("dragenter", (ev: DragEvent) => {
      if (!canAcceptFileDrop() || !hasFileDragTypes(ev)) return;
      ev.preventDefault();
      dragDepth += 1;
      showDropOverlay();
    });

    window.addEventListener("dragover", (ev: DragEvent) => {
      if (!canAcceptFileDrop() || !hasFileDragTypes(ev)) return;
      ev.preventDefault();
      if (ev.dataTransfer) {
        ev.dataTransfer.dropEffect = "copy";
      }
    });

    window.addEventListener("dragleave", () => {
      if (dragDepth <= 0) return;
      dragDepth -= 1;
      if (dragDepth === 0) {
        hideDropOverlay();
      }
    });

    window.addEventListener("drop", (ev: DragEvent) => {
      dragDepth = 0;
      hideDropOverlay();
      if (!canAcceptFileDrop() || !hasFileDragTypes(ev)) return;
      ev.preventDefault();
      const dropped = ev.dataTransfer?.files ? Array.from(ev.dataTransfer.files) : [];
      if (dropped.length > 0) {
        handleIncomingFiles(dropped, false);
      }
    });
  }

  if (typeof document.addEventListener === "function") {
    document.addEventListener("paste", (ev: ClipboardEvent) => {
      if (sendView.classList.contains("hidden") || fileInput.disabled) {
        return;
      }
      const active = document.activeElement as HTMLElement | null;
      if (
        active &&
        (active.tagName === "INPUT" ||
          active.tagName === "TEXTAREA" ||
          active.isContentEditable)
      ) {
        return;
      }
      const pasted = ev.clipboardData?.files
        ? Array.from(ev.clipboardData.files)
        : [];
      if (pasted.length === 0) {
        return;
      }
      ev.preventDefault();
      const extFromMime = (mime: string): string => {
        if (mime === "image/png") return "png";
        if (mime === "image/jpeg") return "jpg";
        if (mime === "image/webp") return "webp";
        if (mime === "image/gif") return "gif";
        if (mime === "text/plain") return "txt";
        return "bin";
      };
      const normalized = pasted.map((f) => {
        if (f.name && f.name.trim().length > 0) {
          return f;
        }
        return new File([f], `clipboard-image.${extFromMime(f.type)}`, {
          type: f.type,
        });
      });
      handleIncomingFiles(normalized, false);
    });
  }

  dropZone.addEventListener("dragover", (ev: DragEvent) => {
    ev.preventDefault();
    if (!fileInput.disabled) {
      dropZone.classList.add("drop-zone--dragover");
    }
  });

  dropZone.addEventListener("dragleave", () => {
    dropZone.classList.remove("drop-zone--dragover");
  });

  dropZone.addEventListener("drop", (ev: DragEvent) => {
    ev.preventDefault();
    ev.stopPropagation();
    dragDepth = 0;
    hideDropOverlay();
    dropZone.classList.remove("drop-zone--dragover");
    if (fileInput.disabled) return;
    const dropped = ev.dataTransfer?.files ? Array.from(ev.dataTransfer.files) : [];
    if (dropped.length > 0) {
      handleIncomingFiles(dropped, false);
    }
  });

  fileInput.addEventListener("change", () => {
    const picked = fileInput.files ? Array.from(fileInput.files) : [];
    const shouldAppend = appendOnNextFilePick;
    appendOnNextFilePick = false;
    handleIncomingFiles(picked, shouldAppend);
  });

  fileRemoveBtn.addEventListener("click", () => {
    setSelectedFiles([]);
  });

  copyUrlBtn.addEventListener("click", () => {
    void copyWithFeedback(shareUrlInput.value, copyUrlBtn, shareUrlInput);
  });

  if (copyCliBtn) {
    copyCliBtn.addEventListener("click", () => {
      if (!shareUrlInput.value) return;
      void copyWithFeedback(
        buildCliReceiveCommand(shareUrlInput.value),
        copyCliBtn
      );
    });
  }

  if (toggleQrBtn && qrWrapEl) {
    toggleQrBtn.addEventListener("click", () => {
      const willHide = !qrWrapEl.classList.contains("hidden");
      if (willHide) {
        hide(qrWrapEl);
      } else {
        show(qrWrapEl);
      }
      toggleQrBtn.dataset.i18n = willHide
        ? "send.success.show_qr"
        : "send.success.hide_qr";
      toggleQrBtn.textContent = t(
        willHide ? "send.success.show_qr" : "send.success.hide_qr"
      );
    });
  }

  if (copyAllLinksBtn) {
    copyAllLinksBtn.addEventListener("click", async () => {
      if (lastMultiShareUrls.length === 0) return;
      try {
        await navigator.clipboard.writeText(lastMultiShareUrls.join("\n"));
        copyAllLinksBtn.textContent = t("send.success.copy_all_copied");
        setTimeout(() => {
          copyAllLinksBtn.textContent = t("send.success.copy_all");
        }, COPY_FEEDBACK_MS);
      } catch {
        // Clipboard unavailable
      }
    });
  }

  if (copyBgCmdBtn) {
    copyBgCmdBtn.addEventListener("click", () => {
      void copyWithFeedback("nulldrop start --background", copyBgCmdBtn);
    });
  }

  if (copyDockerCmdBtn) {
    copyDockerCmdBtn.addEventListener("click", () => {
      void copyWithFeedback("docker compose up -d relay", copyDockerCmdBtn);
    });
  }

  downloadQrBtn.addEventListener("click", () => {
    if (!lastQrSvg) return;
    const blob = new Blob([lastQrSvg], { type: "image/svg+xml" });
    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objectUrl;
    a.download = "nulldrop-qr.svg";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  });

  if (shareUrlBtn) {
    shareUrlBtn.addEventListener("click", async () => {
      if (!lastShareUrl) return;
      if (typeof navigator === "undefined" || typeof navigator.share !== "function") {
        return;
      }
      try {
        await navigator.share({ title: "NullDrop", url: lastShareUrl });
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
      }
    });
  }

  if (revokeDropBtn) {
    revokeDropBtn.addEventListener("click", async () => {
      if (!lastDropId || revokeDropBtn.disabled) return;
      if (!revokePendingConfirm) {
        revokePendingConfirm = true;
        revokeDropBtn.dataset.i18n = "send.success.revoke_confirm";
        revokeDropBtn.textContent = t("send.success.revoke_confirm");
        if (revokeConfirmTimer !== null) clearTimeout(revokeConfirmTimer);
        revokeConfirmTimer = setTimeout(() => {
          clearRevokeConfirm();
        }, 5000);
        return;
      }

      const dropToRevoke = lastDropId;
      clearRevokeConfirm();
      revokeDropBtn.disabled = true;
      try {
        await client.deleteDrop(dropToRevoke);
      } catch (err) {
        if (!(err instanceof RelayHttpError && err.status === 404)) {
          revokeDropBtn.disabled = false;
          showSendError(
            t("error.relay"),
            err instanceof Error ? err.message : t("error.relay_detail")
          );
          return;
        }
      }

      // Drop burned (or already gone): wipe all sensitive link/QR DOM immediately.
      clearLastSentPassword();
      stopExpiryCountdown();
      lastDropId = null;
      lastShareUrl = null;
      shareUrlInput.value = "";
      if (shareUrlSplit) shareUrlSplit.textContent = "";
      qrContainer.textContent = "";
      lastQrSvg = null;
      if (qrWrapEl) hide(qrWrapEl);
      copyUrlBtn.disabled = true;
      if (copyCliBtn) copyCliBtn.disabled = true;
      if (shareUrlBtn) shareUrlBtn.disabled = true;
      if (toggleQrBtn) toggleQrBtn.disabled = true;
      downloadQrBtn.disabled = true;
      revokeDropBtn.disabled = true;
      if (receiptRevokedNotice) show(receiptRevokedNotice);
      hideSendWarning();
    });
  }

  const resetSendView = () => {
    clearRevokeConfirm();
    lastDropId = null;
    lastShareUrl = null;
    if (receiptRevokedNotice) hide(receiptRevokedNotice);
    copyUrlBtn.disabled = false;
    if (copyCliBtn) copyCliBtn.disabled = false;
    if (shareUrlBtn) {
      shareUrlBtn.disabled = false;
      hide(shareUrlBtn);
    }
    if (toggleQrBtn) toggleQrBtn.disabled = false;
    downloadQrBtn.disabled = false;
    if (revokeDropBtn) revokeDropBtn.disabled = false;
    stopExpiryCountdown();
    detachOnlineListener();
    setEngineBadge(document.getElementById("upload-engine-badge"), null);
    if (pausedUpload) {
      pausedUpload.sealer.free();
      pausedUpload = null;
    }
    if (pauseBanner) hide(pauseBanner);
    shareUrlInput.value = "";
    if (shareUrlSplit) shareUrlSplit.textContent = "";
    if (receiptFileEl) receiptFileEl.textContent = "";
    if (receiptSizeEl) receiptSizeEl.textContent = "";
    if (receiptExpiresEl) receiptExpiresEl.textContent = "";
    if (receiptExpiresRow) hide(receiptExpiresRow);
    if (qrPwCaptionEl) hide(qrPwCaptionEl);
    if (qrWrapEl) show(qrWrapEl);
    if (toggleQrBtn) {
      toggleQrBtn.dataset.i18n = "send.success.hide_qr";
      toggleQrBtn.textContent = t("send.success.hide_qr");
    }
    qrContainer.textContent = "";
    lastQrSvg = null;
    lastMultiShareUrls = [];
    lastReceiptFileName = null;
    lastReceiptBundleCount = null;
    if (uploadResultRows) uploadResultRows.textContent = "";
    if (uploadResultList) hide(uploadResultList);
    clearLastSentPassword();
    lastDropExpiresAt = null;
    lastDicewareEntropyBits = null;
    if (secretTextarea) secretTextarea.value = "";
    updateTextCounter();
    if (textNameInput) textNameInput.value = "note.txt";
    if (dicewarePassphraseEl) dicewarePassphraseEl.textContent = "";
    if (dicewareEntropyEl) dicewareEntropyEl.textContent = "";
    if (dicewareOutput) hide(dicewareOutput);
    if (omitFilenameCheckbox) omitFilenameCheckbox.checked = false;
    if (sendPasswordInput) {
      sendPasswordInput.value = "";
      sendPasswordInput.type = "password";
    }
    if (sendPasswordToggle) {
      sendPasswordToggle.textContent = t("send.password.toggle.show");
      sendPasswordToggle.setAttribute(
        "aria-label",
        t("send.password.toggle.show_aria")
      );
    }
    setSelectedFiles([]);
    if (sendMode === "text") {
      setSendMode("text");
    }
    hide(uploadResult);
    if (receiptCreditsBanner) hide(receiptCreditsBanner);
    if (creditUsedWarning) hide(creditUsedWarning);
    creditUsedTokensPendingRemoval = [];
    creditUsedResumeState = null;
    hideSendWarning();
    hide(progressWrap);
    hide(sendError);
    refreshCreditsUi();
  };

  sendAnotherBtn.addEventListener("click", resetSendView);
  if (sendAnotherMultiBtn) {
    sendAnotherMultiBtn.addEventListener("click", resetSendView);
  }

  const finishSendSuccess = (
    files: readonly File[],
    totalPlaintextBytes: number,
    omitFilename: boolean,
    shareUrl: string,
    qrSvg: string,
    expiresAt: string | null,
    activePassword: string | undefined
  ) => {
    clearRevokeConfirm();
    lastShareUrl = shareUrl;
    const dropPathMatch = /\/d\/([A-Za-z0-9_-]{22})(?:#|$)/.exec(shareUrl);
    lastDropId = dropPathMatch ? dropPathMatch[1] : null;
    if (receiptRevokedNotice) hide(receiptRevokedNotice);
    copyUrlBtn.disabled = false;
    if (copyCliBtn) copyCliBtn.disabled = false;
    if (toggleQrBtn) toggleQrBtn.disabled = false;
    downloadQrBtn.disabled = false;
    if (revokeDropBtn) revokeDropBtn.disabled = !lastDropId;
    if (shareUrlBtn) {
      shareUrlBtn.disabled = false;
      if (
        typeof navigator !== "undefined" &&
        typeof navigator.share === "function"
      ) {
        show(shareUrlBtn);
      } else {
        hide(shareUrlBtn);
      }
    }
    lastDropExpiresAt = expiresAt;
    if (files.length >= 2) {
      lastReceiptBundleCount = files.length;
      lastReceiptFileName = null;
    } else {
      lastReceiptBundleCount = null;
      lastReceiptFileName = omitFilename ? null : files[0].name;
    }
    shareUrlInput.value = shareUrl;
    lastQrSvg = qrSvg;

    if (receiptFileEl) {
      if (files.length >= 2) {
        receiptFileEl.textContent = t("send.receipt.bundle", {
          count: files.length,
        });
      } else {
        receiptFileEl.textContent = omitFilename
          ? t("send.receipt.unnamed")
          : files[0].name;
      }
    }
    if (receiptSizeEl) {
      receiptSizeEl.textContent = formatBytes(totalPlaintextBytes);
    }
    if (receiptExpiresRow && receiptExpiresEl) {
      if (expiresAt) {
        receiptExpiresEl.textContent = formatExpiryRelative(expiresAt).text;
        show(receiptExpiresRow);
      } else {
        receiptExpiresEl.textContent = "";
        hide(receiptExpiresRow);
      }
    }

    const hashIdx = shareUrl.indexOf("#");
    if (shareUrlSplit && hashIdx >= 0) {
      const basePart = shareUrl.slice(0, hashIdx);
      const fragPart = shareUrl.slice(hashIdx + 1);
      renderSplitUrl(
        shareUrlSplit,
        basePart,
        fragPart,
        fragPart.startsWith("p1.")
      );
    }

    if (activePassword && sendPasswordWarning) {
      lastSentPassword = activePassword;
      show(sendPasswordWarning);
    }
    if (qrPwCaptionEl) {
      if (activePassword) {
        show(qrPwCaptionEl);
      } else {
        hide(qrPwCaptionEl);
      }
    }
    if (qrWrapEl) show(qrWrapEl);
    if (toggleQrBtn) {
      toggleQrBtn.dataset.i18n = "send.success.hide_qr";
      toggleQrBtn.textContent = t("send.success.hide_qr");
    }

    if (receiptCreditsBanner) {
      if (lastUploadUsedCredits) {
        const receiptGib = formatCreditsAsGib(
          walletCredits.length,
          currentCapabilities.credit_unit_bytes ?? CREDIT_UNIT_BYTES
        );
        if (receiptCreditsRemaining) {
          receiptCreditsRemaining.textContent = t(
            "send.credits.receipt_remaining",
            { count: walletCredits.length, gib: receiptGib }
          );
        }
        if (receiptDownloadCreditsBtn) {
          if (walletCredits.length > 0) {
            receiptDownloadCreditsBtn.textContent = t(
              "send.credits.download_remaining",
              { gib: receiptGib }
            );
            show(receiptDownloadCreditsBtn);
          } else {
            hide(receiptDownloadCreditsBtn);
          }
        }
        if (receiptSaveCreditsInplaceBtn) {
          if (walletCredits.length > 0 && creditsFileHandle !== null) {
            show(receiptSaveCreditsInplaceBtn);
          } else {
            hide(receiptSaveCreditsInplaceBtn);
          }
        }
        show(receiptCreditsBanner);
      } else {
        hide(receiptCreditsBanner);
      }
    }

    const parser = new DOMParser();
    const svgDoc = parser.parseFromString(qrSvg, "image/svg+xml");
    qrContainer.textContent = "";
    qrContainer.appendChild(document.importNode(svgDoc.documentElement, true));
    showSendWarning(expiresAt);
    startExpiryCountdown(expiresAt);
    show(uploadResult);
  };

  const enterPausedState = (state: PausedUploadState) => {
    pausedUpload = state;
    activeDropId = state.dropId;
    hide(cancelBtn);
    if (pauseBanner) show(pauseBanner);
    detachOnlineListener();
    onlineResumeHandler = () => {
      onlineResumeHandler = null;
      if (pausedUpload) {
        void resumePausedUpload();
      }
    };
    window.addEventListener("online", onlineResumeHandler, { once: true });
  };

  const resumePausedUpload = async () => {
    const state = pausedUpload;
    if (!state) return;
    detachOnlineListener();
    pausedUpload = null;
    if (pauseBanner) hide(pauseBanner);
    if (creditUsedWarning) hide(creditUsedWarning);
    hide(sendError);
    show(cancelBtn);
    show(sendWarning);
    abortController = new AbortController();

    try {
      const outcome = await runUploadChunks(
        client,
        state,
        abortController.signal,
        true,
        true
      );
      if (outcome.kind === "paused") {
        enterPausedState(outcome.state);
        return;
      }
      if (outcome.kind === "credit_used") {
        showCreditUsedHalt(outcome.failedCredits, outcome.state);
        return;
      }
      activeDropId = null;
      finishSendSuccess(
        state.files,
        state.totalPlaintextBytes,
        state.omitFilename,
        outcome.shareUrl,
        outcome.qrSvg,
        outcome.expiresAt,
        state.activePassword
      );
    } catch (err) {
      activeDropId = null;
      if (err instanceof DOMException && err.name === "AbortError") {
        progressLabel.textContent = t("progress.cancelled");
      } else {
        const ux = mapErrorToUx(err, "send");
        showSendError(ux.title, ux.detail, ux.code);
      }
    } finally {
      abortController = null;
      if (!pausedUpload) {
        hide(cancelBtn);
        hide(sendWarning);
        setFormLocked(false);
      }
    }
  };

  const cancelPausedUpload = async () => {
    const state = pausedUpload;
    detachOnlineListener();
    pausedUpload = null;
    creditUsedResumeState = null;
    creditUsedTokensPendingRemoval = [];
    if (pauseBanner) hide(pauseBanner);
    if (creditUsedWarning) hide(creditUsedWarning);
    if (state) {
      const dropToDelete = state.dropId;
      state.sealer.free();
      activeDropId = null;
      try {
        await client.deleteDrop(dropToDelete);
      } catch {
        // Best-effort cancel
      }
    }
    hide(cancelBtn);
    hide(sendWarning);
    progressLabel.textContent = t("progress.cancelled");
    setFormLocked(false);
  };

  if (resumeBtn) {
    resumeBtn.addEventListener("click", () => {
      void resumePausedUpload();
    });
  }

  if (pauseCancelBtn) {
    pauseCancelBtn.addEventListener("click", () => {
      void cancelPausedUpload();
    });
  }

  cancelBtn.addEventListener("click", async () => {
    if (abortController) {
      abortController.abort();
    }
    const dropToDelete = activeDropId;
    activeDropId = null;
    if (dropToDelete) {
      try {
        await client.deleteDrop(dropToDelete);
      } catch {
        // Best-effort cancel
      }
    }
  });

  const appendMultiResultRow = (
    file: File,
    isProtected: boolean,
    res:
      | { ok: true; shareUrl: string; qrSvg: string }
      | { ok: false; title: string; detail: string }
  ) => {
    if (!uploadResultRows) return;
    const row = document.createElement("div");
    row.className = `upload-result-list__row ${
      res.ok ? "upload-result-list__row--ok" : "upload-result-list__row--error"
    }`;

    const header = document.createElement("div");
    header.className = "upload-result-list__row-header";
    const meta = document.createElement("span");
    meta.className = "upload-result-list__filename";
    meta.textContent = t("send.result.file_row", {
      filename: file.name,
      size: formatBytes(file.size),
    });
    const badge = document.createElement("span");
    badge.className = res.ok
      ? "upload-result-list__badge upload-result-list__badge--ok"
      : "upload-result-list__badge upload-result-list__badge--error";
    badge.dataset.i18n = res.ok
      ? "send.result.row_ok"
      : "send.result.row_error";
    badge.textContent = res.ok
      ? t("send.result.row_ok")
      : t("send.result.row_error");
    header.appendChild(meta);
    header.appendChild(badge);
    row.appendChild(header);

    if (res.ok) {
      const splitBox = document.createElement("div");
      splitBox.className = "split-url";
      const hashIdx = res.shareUrl.indexOf("#");
      if (hashIdx >= 0) {
        const basePart = res.shareUrl.slice(0, hashIdx);
        const fragPart = res.shareUrl.slice(hashIdx + 1);
        renderSplitUrl(
          splitBox,
          basePart,
          fragPart,
          fragPart.startsWith("p1.")
        );
      }

      const urlInput = document.createElement("input");
      urlInput.type = "text";
      urlInput.readOnly = true;
      urlInput.tabIndex = -1;
      urlInput.className = "sr-only";
      urlInput.value = res.shareUrl;
      urlInput.dataset.i18nAriaLabel = "send.success.url_aria";
      urlInput.setAttribute("aria-label", t("send.success.url_aria"));

      const actionsRow = document.createElement("div");
      actionsRow.className = "upload-result__actions";

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn--primary btn--tiny";
      copyBtn.dataset.i18n = "send.result.row_copy";
      copyBtn.textContent = t("send.result.row_copy");
      copyBtn.addEventListener("click", () => {
        void copyWithFeedback(res.shareUrl, copyBtn, urlInput);
      });

      const qrBtn = document.createElement("button");
      qrBtn.type = "button";
      qrBtn.className = "btn btn--ghost btn--tiny";
      qrBtn.dataset.i18n = "send.result.row_qr";
      qrBtn.textContent = t("send.result.row_qr");

      const qrWrap = document.createElement("div");
      qrWrap.className = "qr-wrap hidden";
      const qrBox = document.createElement("div");
      qrBox.className = "qr-container";
      const parser = new DOMParser();
      const svgDoc = parser.parseFromString(res.qrSvg, "image/svg+xml");
      qrBox.appendChild(document.importNode(svgDoc.documentElement, true));
      qrWrap.appendChild(qrBox);
      if (isProtected) {
        const cap = document.createElement("p");
        cap.className = "qr-caption";
        cap.dataset.i18n = "send.success.qr_pw_caption";
        cap.textContent = t("send.success.qr_pw_caption");
        qrWrap.appendChild(cap);
      }

      qrBtn.addEventListener("click", () => {
        const hiddenNow = qrWrap.classList.toggle("hidden");
        qrBtn.dataset.i18n = hiddenNow
          ? "send.result.row_qr"
          : "send.success.hide_qr";
        qrBtn.textContent = t(
          hiddenNow ? "send.result.row_qr" : "send.success.hide_qr"
        );
      });

      actionsRow.appendChild(copyBtn);
      actionsRow.appendChild(qrBtn);
      row.appendChild(splitBox);
      row.appendChild(urlInput);
      row.appendChild(actionsRow);
      row.appendChild(qrWrap);
    } else {
      const errP = document.createElement("p");
      errP.className = "upload-result-list__error-text";
      errP.textContent = `${res.title} ${res.detail}`.trim();
      row.appendChild(errP);
    }

    uploadResultRows.appendChild(row);
    if (uploadResultList) {
      show(uploadResultList);
    }
  };

  sendBtn.addEventListener("click", async () => {
    let files: File[];
    if (sendMode === "text") {
      const rawText = secretTextarea?.value ?? "";
      if (rawText.length === 0) {
        showSendError(t("error.text_empty"), "");
        return;
      }
      files = [buildTextModeFile(rawText, textNameInput?.value ?? "")];
    } else {
      files = selectedFiles.slice();
      if (files.length === 0) return;
    }

    hide(sendError);
    hide(uploadResult);
    if (receiptCreditsBanner) hide(receiptCreditsBanner);
    if (creditUsedWarning) hide(creditUsedWarning);
    creditUsedTokensPendingRemoval = [];
    creditUsedResumeState = null;
    stopExpiryCountdown();
    if (uploadResultList) hide(uploadResultList);
    if (uploadResultRows) uploadResultRows.textContent = "";
    if (pauseBanner) hide(pauseBanner);
    hideSendWarning();
    lastDropExpiresAt = null;
    lastMultiShareUrls = [];
    lastUploadUsedCredits = false;
    show(progressWrap);
    show(sendWarning);
    show(cancelBtn);
    setFormLocked(true);

    abortController = new AbortController();
    activeDropId = null;

    const activePassword =
      sendPasswordInput && sendPasswordInput.value.length > 0
        ? sendPasswordInput.value
        : undefined;
    if (sendPasswordInput) {
      sendPasswordInput.value = "";
      sendPasswordInput.type = "password";
    }
    if (sendPasswordToggle) {
      sendPasswordToggle.textContent = t("send.password.toggle.show");
      sendPasswordToggle.setAttribute(
        "aria-label",
        t("send.password.toggle.show_aria")
      );
    }
    clearLastSentPassword();

    const activeLicense =
      licenseSection && !licenseSection.hidden && licenseInput
        ? licenseInput.value.trim() || undefined
        : undefined;
    const useCredits =
      !activeLicense &&
      Boolean(currentCapabilities.credits_enabled) &&
      walletCredits.length > 0;
    const activeTtl =
      (activeLicense || useCredits) && ttlSection && !ttlSection.hidden
        ? currentTtlSecs
        : undefined;

    let creditUsedAtCreate = false;
    const creditSession: CreditUploadSession | undefined = useCredits
      ? {
          getTokens: () => walletCredits,
          getEpochCerts: () => walletEpochCerts,
          pinnedKids: new Set<string>(),
          onCreditsSpent: (used) => {
            lastUploadUsedCredits = true;
            removeCreditsFromWallet(used);
          },
          onCreditUsedError: (failed) => {
            creditUsedAtCreate = true;
            showCreditUsedHalt(failed, null);
          },
        }
      : undefined;

    const omitFilename = Boolean(omitFilenameCheckbox?.checked);

    try {
      const outcome = await sendFiles(
        client,
        files,
        abortController.signal,
        (dropId) => {
          activeDropId = dropId;
        },
        {
          license: activeLicense,
          credits: creditSession,
          ttlSecs: activeTtl,
          capabilities: currentCapabilities,
          password: activePassword,
          allowPause: true,
          omitFilename,
        }
      );

      if (outcome.kind === "paused") {
        enterPausedState(outcome.state);
        return;
      }
      if (outcome.kind === "credit_used") {
        showCreditUsedHalt(outcome.failedCredits, outcome.state);
        return;
      }
      const totalPlaintextBytes = files.reduce((acc, f) => acc + f.size, 0);
      finishSendSuccess(
        files,
        totalPlaintextBytes,
        omitFilename,
        outcome.shareUrl,
        outcome.qrSvg,
        outcome.expiresAt,
        activePassword
      );
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        progressLabel.textContent = t("progress.cancelled");
      } else if (err instanceof BundleValidationError) {
        hide(progressWrap);
        showSendError(err.title, err.detail, err.code);
      } else if (creditUsedAtCreate) {
        hide(progressWrap);
      } else {
        const ux = mapErrorToUx(err, "send");
        showSendError(ux.title, ux.detail, ux.code);
      }
    } finally {
      abortController = null;
      if (!pausedUpload) {
        hide(cancelBtn);
        hide(sendWarning);
        setFormLocked(false);
      }
    }
  });
}

function initReceiveView(
  client: RelayClient,
  overrideLocation?: { pathname: string; hash: string }
): void {
  if (receiveViewAbort) {
    receiveViewAbort.abort();
  }
  receiveViewAbort = new AbortController();
  const signal = receiveViewAbort.signal;
  const listenerOpts = { signal };

  const receiveView = byId<HTMLElement>("receive-view");
  const tabSend = byId<HTMLButtonElement>("tab-send");
  const controlsEl = byId<HTMLElement>("receive-controls");
  const saveAsInput = byId<HTMLInputElement>("save-as");
  const claimBtn = byId<HTMLButtonElement>("claim-btn");
  const copyHashBtn = byId<HTMLButtonElement>("copy-hash-btn");
  const hashEl = byId<HTMLElement>("result-hash");
  const receiveSendAnotherBtn = document.getElementById(
    "receive-send-another-btn"
  ) as HTMLButtonElement | null;
  const viewAsTextBtn = document.getElementById(
    "view-as-text-btn"
  ) as HTMLButtonElement | null;
  const textPreviewWrap = document.getElementById("text-preview");
  const textPreviewContent = document.getElementById(
    "text-preview-content"
  ) as HTMLTextAreaElement | null;
  const textPreviewCopyBtn = document.getElementById(
    "text-preview-copy-btn"
  ) as HTMLButtonElement | null;
  const bundleManifestEl = document.getElementById("bundle-manifest");
  const bundleManifestSummaryEl = document.getElementById(
    "bundle-manifest-summary"
  );
  const bundleDownloadAllBtn = document.getElementById(
    "bundle-download-all-btn"
  ) as HTMLButtonElement | null;
  const bundleManifestTbody = document.getElementById("bundle-manifest-tbody");
  let decodedPreviewText: string | null = null;
  let decryptedBundleFiles: DecryptedBundleFile[] = [];
  const bundleRowButtons: HTMLButtonElement[] = [];
  const bundleDownloadTimers: Array<ReturnType<typeof setTimeout>> = [];

  // Reset transient receive DOM state on entry (supports SPA transitions from Receive tab).
  const resultSuccessEl = document.getElementById("result-success");
  const resultErrorEl = document.getElementById("result-error");
  const downloadProgressEl = document.getElementById("download-progress");
  const receiveWarningEl = document.getElementById("receive-warning");
  if (resultSuccessEl) hide(resultSuccessEl);
  if (resultErrorEl) hide(resultErrorEl);
  if (downloadProgressEl) hide(downloadProgressEl);
  if (receiveWarningEl) hide(receiveWarningEl);
  if (bundleManifestEl) hide(bundleManifestEl);
  if (textPreviewWrap) hide(textPreviewWrap);
  if (viewAsTextBtn) hide(viewAsTextBtn);
  setEngineBadge(document.getElementById("download-engine-badge"), null);
  claimBtn.disabled = false;
  saveAsInput.disabled = false;
  show(controlsEl);

  const triggerBlobDownload = (blob: Blob, filename: string) => {
    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objectUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  };

  const markBundleBtnSaved = (btn: HTMLButtonElement) => {
    btn.classList.add("btn--copied");
    btn.dataset.i18n = "receive.bundle.saved";
    btn.textContent = t("receive.bundle.saved");
  };

  const renderBundleManifest = (files: DecryptedBundleFile[]) => {
    decryptedBundleFiles = files;
    bundleRowButtons.length = 0;
    if (!bundleManifestEl || !bundleManifestTbody) return;
    const totalSize = files.reduce((acc, f) => acc + f.size, 0);
    if (bundleManifestSummaryEl) {
      bundleManifestSummaryEl.textContent = t("receive.bundle.summary", {
        count: files.length,
        size: formatBytes(totalSize),
      });
    }
    bundleManifestTbody.textContent = "";
    for (const entry of files) {
      const tr = document.createElement("tr");
      const tdName = document.createElement("td");
      tdName.className = "bundle-manifest__name";
      tdName.textContent = entry.name;

      const tdSize = document.createElement("td");
      tdSize.className = "bundle-manifest__size";
      tdSize.textContent = formatBytes(entry.size);

      const tdAct = document.createElement("td");
      tdAct.className = "bundle-manifest__action";
      const dlBtn = document.createElement("button");
      dlBtn.type = "button";
      dlBtn.className = "btn btn--ghost btn--tiny";
      dlBtn.dataset.i18n = "receive.bundle.download";
      dlBtn.textContent = t("receive.bundle.download");
      dlBtn.addEventListener(
        "click",
        () => {
          triggerBlobDownload(entry.blob, entry.name);
          markBundleBtnSaved(dlBtn);
        },
        listenerOpts
      );
      bundleRowButtons.push(dlBtn);
      tdAct.appendChild(dlBtn);

      tr.appendChild(tdName);
      tr.appendChild(tdSize);
      tr.appendChild(tdAct);
      bundleManifestTbody.appendChild(tr);
    }
    show(bundleManifestEl);
  };

  if (bundleDownloadAllBtn) {
    bundleDownloadAllBtn.addEventListener(
      "click",
      () => {
        decryptedBundleFiles.forEach((entry, idx) => {
          const timerId = setTimeout(() => {
            const pos = bundleDownloadTimers.indexOf(timerId);
            if (pos >= 0) bundleDownloadTimers.splice(pos, 1);
            if (signal.aborted) return;
            triggerBlobDownload(entry.blob, entry.name);
            const btn = bundleRowButtons[idx];
            if (btn) {
              markBundleBtnSaved(btn);
            }
          }, idx * 150);
          bundleDownloadTimers.push(timerId);
        });
      },
      listenerOpts
    );
  }

  if (viewAsTextBtn && textPreviewWrap && textPreviewContent) {
    viewAsTextBtn.addEventListener(
      "click",
      () => {
        if (decodedPreviewText === null) return;
        textPreviewContent.value = decodedPreviewText;
        textPreviewWrap.classList.toggle("hidden");
      },
      listenerOpts
    );
  }

  if (textPreviewCopyBtn && textPreviewContent) {
    textPreviewCopyBtn.addEventListener(
      "click",
      () => {
        void copyWithFeedback(
          textPreviewContent.value,
          textPreviewCopyBtn,
          textPreviewContent
        );
      },
      listenerOpts
    );
  }

  if (receiveSendAnotherBtn) {
    receiveSendAnotherBtn.addEventListener(
      "click",
      () => {
        location.assign("/");
      },
      listenerOpts
    );
  }

  setActiveTab("receive");
  show(receiveView);

  if (!overrideLocation) {
    tabSend.addEventListener(
      "click",
      () => {
        location.assign("/");
      },
      listenerOpts
    );
  }

  // Parse and validate fragment immediately on load, then strip it from
  // the address bar BEFORE any network call.
  const sourcePathname = overrideLocation
    ? overrideLocation.pathname
    : location.pathname;
  const sourceHash = overrideLocation ? overrideLocation.hash : location.hash;
  const parsed = parseFragment(sourcePathname, sourceHash);
  if (location.hash) {
    history.replaceState(null, "", location.pathname);
  }

  const pwPrompt = document.getElementById("receive-password-prompt");
  const pwInput = document.getElementById(
    "receive-password"
  ) as HTMLInputElement | null;
  const pwToggle = document.getElementById(
    "receive-password-toggle"
  ) as HTMLButtonElement | null;
  const unlockBtn = document.getElementById(
    "receive-unlock-btn"
  ) as HTMLButtonElement | null;
  const pwStatus = document.getElementById("receive-password-status");
  const kdfProgress = document.getElementById("receive-kdf-progress");
  const pwError = document.getElementById("receive-password-error");
  if (pwPrompt) hide(pwPrompt);
  if (pwStatus) hide(pwStatus);
  if (kdfProgress) hide(kdfProgress);
  if (pwError) {
    pwError.textContent = "";
    hide(pwError);
  }
  if (pwInput) {
    pwInput.value = "";
    pwInput.disabled = false;
  }

  if (!parsed.ok) {
    hide(controlsEl);
    showError(parsed.error, t("error.fragment_detail"), "missing fragment");
    return;
  }

  const dropId = parsed.dropId;
  let keyBytes: Uint8Array | null = null;
  let protectedFragment: ProtectedFragment | null = null;

  signal.addEventListener(
    "abort",
    () => {
      if (keyBytes) {
        zeroize(keyBytes);
        keyBytes = null;
      }
      if (protectedFragment) {
        zeroize(protectedFragment.salt);
        zeroize(protectedFragment.wrappedDek);
        protectedFragment = null;
      }
      decodedPreviewText = null;
      decryptedBundleFiles = [];
      bundleRowButtons.length = 0;
      for (const tid of bundleDownloadTimers) {
        clearTimeout(tid);
      }
      bundleDownloadTimers.length = 0;
      if (textPreviewContent) textPreviewContent.value = "";
      if (pwInput) {
        pwInput.value = "";
        pwInput.type = "password";
      }
      if (pwToggle) {
        pwToggle.textContent = t("send.password.toggle.show");
        pwToggle.setAttribute(
          "aria-label",
          t("send.password.toggle.show_aria")
        );
        pwToggle.setAttribute("aria-pressed", "false");
      }
      hashEl.textContent = "";
      if (bundleManifestTbody) bundleManifestTbody.textContent = "";
      saveAsInput.value = "";
    },
    { once: true }
  );
  const isProtected = parsed.key.kind === "protected";
  saveAsInput.value = parsed.filename ?? defaultFilename(dropId);

  const receiveManifest = document.getElementById("receive-manifest");
  const receiveManifestFile = document.getElementById("receive-manifest-file");
  const receiveManifestProtection = document.getElementById(
    "receive-manifest-protection"
  );
  const receiveUrlSplit = document.getElementById("receive-url-split");

  const renderReceiveManifest = () => {
    if (receiveManifestFile) {
      receiveManifestFile.textContent =
        parsed.filename ?? t("send.receipt.unnamed");
    }
    if (receiveManifestProtection) {
      receiveManifestProtection.textContent = isProtected
        ? t("receive.manifest.protection_pw")
        : t("receive.manifest.protection_plain");
    }
    if (receiveManifest) {
      show(receiveManifest);
    }
    if (receiveUrlSplit) {
      const basePart = `${location.origin}${sourcePathname}`;
      const maskedFrag = isProtected
        ? t("split_url.redacted_pw")
        : t("split_url.redacted");
      renderSplitUrl(receiveUrlSplit, basePart, maskedFrag, isProtected);
      show(receiveUrlSplit);
    }
  };
  renderReceiveManifest();

  if (pwInput && pwToggle) {
    pwToggle.addEventListener(
      "click",
      () => {
        const revealing = pwInput.type === "password";
        pwInput.type = revealing ? "text" : "password";
        pwToggle.textContent = revealing
          ? t("send.password.toggle.hide")
          : t("send.password.toggle.show");
        pwToggle.setAttribute(
          "aria-label",
          revealing
            ? t("send.password.toggle.hide_aria")
            : t("send.password.toggle.show_aria")
        );
        pwToggle.setAttribute("aria-pressed", String(revealing));
      },
      listenerOpts
    );
  }

  activeReceiveLangRefresh = () => {
    renderReceiveManifest();
    if (bundleManifestSummaryEl && decryptedBundleFiles.length > 0) {
      const totalSize = decryptedBundleFiles.reduce((acc, f) => acc + f.size, 0);
      bundleManifestSummaryEl.textContent = t("receive.bundle.summary", {
        count: decryptedBundleFiles.length,
        size: formatBytes(totalSize),
      });
    }
    if (pwInput && pwToggle) {
      const isText = pwInput.type === "text";
      pwToggle.textContent = isText
        ? t("send.password.toggle.hide")
        : t("send.password.toggle.show");
      pwToggle.setAttribute(
        "aria-label",
        isText
          ? t("send.password.toggle.hide_aria")
          : t("send.password.toggle.show_aria")
      );
    }
  };

  if (parsed.key.kind === "unprotected") {
    keyBytes = parsed.key.dek;
  } else {
    protectedFragment = parsed.key;
    hide(controlsEl);
    if (pwPrompt) {
      show(pwPrompt);
    }
    const attemptUnlock = async () => {
      if (!protectedFragment || !pwInput || !unlockBtn) return;
      const password = pwInput.value;
      if (pwError) {
        pwError.textContent = "";
        hide(pwError);
      }
      if (!password) {
        if (pwError) {
          pwError.textContent = t("receive.password.error");
          show(pwError);
        }
        return;
      }
      unlockBtn.disabled = true;
      pwInput.disabled = true;
      if (pwStatus) show(pwStatus);
      if (kdfProgress) show(kdfProgress);

      try {
        const unwrapped = await unwrapDekInWorker(
          password,
          protectedFragment.salt,
          protectedFragment.wrappedDek,
          signal
        );
        if (signal.aborted) {
          zeroize(unwrapped);
          return;
        }
        keyBytes = unwrapped;
        if (protectedFragment) {
          zeroize(protectedFragment.salt);
          zeroize(protectedFragment.wrappedDek);
          protectedFragment = null;
        }
        pwInput.value = "";
        if (pwStatus) hide(pwStatus);
        if (kdfProgress) hide(kdfProgress);
        if (pwPrompt) hide(pwPrompt);
        show(controlsEl);
      } catch {
        if (signal.aborted) return;
        if (pwStatus) hide(pwStatus);
        if (kdfProgress) hide(kdfProgress);
        if (pwError) {
          pwError.textContent = t("receive.password.error");
          show(pwError);
        }
      } finally {
        if (!signal.aborted) {
          unlockBtn.disabled = false;
          pwInput.disabled = false;
        }
      }
    };

    if (unlockBtn) {
      unlockBtn.addEventListener(
        "click",
        () => {
          void attemptUnlock();
        },
        listenerOpts
      );
    }
    if (pwInput) {
      pwInput.addEventListener(
        "keydown",
        (ev: KeyboardEvent) => {
          if (ev.key === "Enter") {
            ev.preventDefault();
            void attemptUnlock();
          }
        },
        listenerOpts
      );
    }
  }

  copyHashBtn.addEventListener(
    "click",
    () => {
      void copyWithFeedback(hashEl.textContent ?? "", copyHashBtn);
    },
    listenerOpts
  );

  claimBtn.addEventListener(
    "click",
    async () => {
      const activeKey = keyBytes;
      if (!activeKey) {
        showError(t("error.missing_key"), t("error.reload_link_detail"));
        return;
      }
      keyBytes = null;

      claimBtn.disabled = true;
      saveAsInput.disabled = true;

      const defaultName = defaultFilename(dropId);
      const userEditedFilename =
        saveAsInput.value.trim().length > 0 &&
        saveAsInput.value.trim() !== (parsed.filename ?? defaultName);

      const outcome = await receiveFile(
        client,
        dropId,
        activeKey,
        saveAsInput.value,
        (decodedText) => {
          decodedPreviewText = decodedText;
          if (viewAsTextBtn) {
            show(viewAsTextBtn);
          }
        },
        {
          hasFragmentFilename: parsed.filename !== null,
          userEditedFilename,
          onBundleReady: (bundleFiles) => {
            renderBundleManifest(bundleFiles);
          },
        }
      );
      if (outcome === "cancelled") {
        keyBytes = activeKey;
        claimBtn.disabled = false;
        saveAsInput.disabled = false;
      }
    },
    listenerOpts
  );
}

export function shouldShowBackgroundOptions(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase();
  if (
    lower === "localhost" ||
    lower === "127.0.0.1" ||
    lower === "::1" ||
    lower === "[::1]"
  ) {
    return true;
  }
  if (lower.endsWith(".onion") && lower.length > ".onion".length) {
    return true;
  }
  return false;
}

export function formatExpiryRelative(
  expiresAtIso: string | null,
  nowMs = Date.now()
): {
  text: string;
  title: string;
} {
  if (!expiresAtIso) {
    return { text: t("send.expiry.hours_mins", { h: 48, m: 0 }), title: "" };
  }
  const expMs = Date.parse(expiresAtIso);
  if (!Number.isFinite(expMs)) {
    return { text: expiresAtIso, title: expiresAtIso };
  }
  const remSecs = Math.max(0, Math.floor((expMs - nowMs) / 1000));
  if (remSecs > 48 * 3600) {
    const days = Math.floor(remSecs / 86_400);
    const hours = Math.floor((remSecs % 86_400) / 3600);
    return {
      text: t("send.expiry.days_hours", { d: days, h: hours }),
      title: new Date(expMs).toUTCString(),
    };
  }
  const hours = Math.floor(remSecs / 3600);
  const mins = Math.floor((remSecs % 3600) / 60);
  return {
    text: t("send.expiry.hours_mins", { h: hours, m: mins }),
    title: new Date(expMs).toUTCString(),
  };
}

function showSendWarning(expiresAtIso: string | null): void {
  const box = document.getElementById("send-warning");
  if (!box) return;
  const expiryEl = document.getElementById("send-warning-expiry");
  if (expiryEl) {
    const { text, title } = formatExpiryRelative(expiresAtIso);
    expiryEl.textContent = text;
    if (title) {
      expiryEl.title = title;
    }
  }
  const optionsEl = document.getElementById("send-warning-options");
  if (optionsEl) {
    optionsEl.hidden = !shouldShowBackgroundOptions(location.hostname);
  }
  box.hidden = false;
}

function hideSendWarning(): void {
  const box = document.getElementById("send-warning");
  if (box) {
    box.hidden = true;
  }
}

export function shouldShowClearnetBanner(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase();
  if (
    lower === "localhost" ||
    lower === "127.0.0.1" ||
    lower === "::1" ||
    lower === "[::1]"
  ) {
    return false;
  }
  if (lower.endsWith(".onion") && lower.length > ".onion".length) {
    return false;
  }
  return true;
}

function updateLangToggleUI(): void {
  const active = getLang();
  const langSelect = document.getElementById(
    "lang-select"
  ) as HTMLSelectElement | null;
  if (langSelect) {
    langSelect.value = active;
  }
}

function getEffectiveTheme(): "light" | "dark" {
  if (themeOverride !== null) {
    return themeOverride;
  }
  if (
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches
  ) {
    return "dark";
  }
  return "light";
}

function updateThemeToggleUI(): void {
  const btn = document.getElementById("theme-toggle") as HTMLButtonElement | null;
  if (!btn) return;
  const effective = getEffectiveTheme();
  const isDark = effective === "dark";
  const labelKey = isDark ? "header.theme.to_light" : "header.theme.to_dark";
  const ariaKey = isDark
    ? "header.theme.to_light_aria"
    : "header.theme.to_dark_aria";
  btn.dataset.i18n = labelKey;
  btn.dataset.i18nAriaLabel = ariaKey;
  btn.textContent = t(labelKey);
  btn.setAttribute("aria-label", t(ariaKey));
  btn.setAttribute("aria-pressed", String(isDark));
}

function switchLang(lang: Lang): void {
  setLang(lang);
  hydrate();
  updateLangToggleUI();
  updateThemeToggleUI();
  for (const cb of onLangChangeCallbacks) {
    cb();
  }
  if (activeReceiveLangRefresh) {
    activeReceiveLangRefresh();
  }
}

function initStatusModal(client: RelayClient): void {
  const statusTransparencyBtn = document.getElementById(
    "status-transparency-btn"
  ) as HTMLButtonElement | null;
  const statusModal = document.getElementById("status-modal");
  const statusModalClose = document.getElementById(
    "status-modal-close"
  ) as HTMLButtonElement | null;
  const statusModalError = document.getElementById("status-modal-error");
  const statusModalMeta = document.getElementById("status-modal-meta");
  const statusModalEpochs = document.getElementById("status-modal-epochs");

  const closeStatusModal = () => {
    if (statusModal) hide(statusModal);
    if (statusTransparencyBtn) statusTransparencyBtn.focus();
  };

  const openStatusModal = async () => {
    if (!statusModal) return;
    if (statusModalError) {
      statusModalError.textContent = "";
      hide(statusModalError);
    }
    if (statusModalMeta) statusModalMeta.textContent = "";
    if (statusModalEpochs) {
      statusModalEpochs.textContent = t("status.modal.loading");
    }
    show(statusModal);
    if (statusModalClose) statusModalClose.focus();

    try {
      const st = await client.getStatus();
      if (statusModalMeta) {
        statusModalMeta.textContent = "";
        const addMetaRow = (label: string, value: string, mono = true) => {
          const row = document.createElement("div");
          row.className = "receipt-meta__row";
          const dt = document.createElement("dt");
          dt.className = "receipt-meta__key";
          dt.textContent = label;
          const dd = document.createElement("dd");
          dd.className = mono
            ? "receipt-meta__val receipt-meta__val--mono"
            : "receipt-meta__val";
          dd.textContent = value;
          row.appendChild(dt);
          row.appendChild(dd);
          statusModalMeta.appendChild(row);
        };
        addMetaRow(t("status.modal.version"), `v${st.version}`);
        addMetaRow(t("status.modal.uptime"), formatUptime(st.uptime_secs));
        addMetaRow(
          t("status.modal.credits"),
          st.credits_enabled
            ? t("status.modal.credits_on")
            : t("status.modal.credits_off"),
          false
        );
      }
      if (statusModalEpochs) {
        statusModalEpochs.textContent = "";
        if (st.active_epochs.length === 0) {
          const empty = document.createElement("p");
          empty.className = "payment-modal__subtitle";
          empty.textContent = t("status.modal.no_epochs");
          statusModalEpochs.appendChild(empty);
        } else {
          for (const ep of st.active_epochs) {
            const card = document.createElement("div");
            card.className = "status-epoch-row";

            const head = document.createElement("div");
            head.className = "status-epoch-row__head";
            const kidEl = document.createElement("span");
            kidEl.className = "status-epoch-row__kid";
            kidEl.textContent = `${t("status.modal.epoch_label")} ${ep.kid}`;
            const expEl = document.createElement("span");
            expEl.className = "status-epoch-row__exp";
            expEl.textContent = ep.expires_at;
            head.appendChild(kidEl);
            head.appendChild(expEl);

            const fpRow = document.createElement("div");
            fpRow.className = "status-epoch-fp";
            const hashEl = document.createElement("code");
            hashEl.className = "status-epoch-fp__hash";
            hashEl.textContent = ep.spki_sha256;
            const copyFpBtn = document.createElement("button");
            copyFpBtn.type = "button";
            copyFpBtn.className = "btn btn--ghost btn--tiny";
            copyFpBtn.textContent = t("status.modal.copy_fp");
            copyFpBtn.addEventListener("click", () => {
              void copyWithFeedback(ep.spki_sha256, copyFpBtn);
            });
            fpRow.appendChild(hashEl);
            fpRow.appendChild(copyFpBtn);

            card.appendChild(head);
            card.appendChild(fpRow);
            statusModalEpochs.appendChild(card);
          }
        }
      }
    } catch {
      if (statusModalEpochs) statusModalEpochs.textContent = "";
      if (statusModalError) {
        statusModalError.textContent = t("status.modal.error");
        show(statusModalError);
      }
    }
  };

  if (statusTransparencyBtn) {
    statusTransparencyBtn.addEventListener("click", () => {
      void openStatusModal();
    });
  }
  if (statusModalClose) {
    statusModalClose.addEventListener("click", closeStatusModal);
  }
  if (statusModal) {
    statusModal.addEventListener("click", (ev: MouseEvent) => {
      if (ev.target === statusModal) closeStatusModal();
    });
    window.addEventListener("keydown", (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && !statusModal.classList.contains("hidden")) {
        closeStatusModal();
      }
    });
  }
}

export function bootstrap(): void {
  const initialLang = detectLang();
  setLang(initialLang);
  hydrate();
  updateLangToggleUI();
  updateThemeToggleUI();

  const themeBtn = document.getElementById("theme-toggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      themeOverride = getEffectiveTheme() === "dark" ? "light" : "dark";
      if (typeof document !== "undefined" && document.documentElement) {
        document.documentElement.dataset.theme = themeOverride;
      }
      updateThemeToggleUI();
    });
  }

  const langSelect = document.getElementById(
    "lang-select"
  ) as HTMLSelectElement | null;
  if (langSelect) {
    langSelect.addEventListener("change", () => {
      if (isSupportedLang(langSelect.value)) {
        switchLang(langSelect.value);
      }
    });
  }

  const banner = document.getElementById("clearnet-banner");
  if (banner) {
    banner.hidden = !shouldShowClearnetBanner(location.hostname);
  }

  if (!hasRequiredCapabilities()) {
    if (shouldStripReceiveFragment(location.pathname, location.hash)) {
      history.replaceState(null, "", location.pathname);
    }
    show(byId<HTMLElement>("unsupported-view"));
    return;
  }

  const client = new RelayClient(location.origin);
  initStatusModal(client);
  if (location.pathname.startsWith("/d/")) {
    initReceiveView(client);
  } else {
    let initialBuyClaim: BuyClaimFragment | null = null;
    if (location.hash) {
      initialBuyClaim = parseBuyClaimFragment(location.hash);
      if (initialBuyClaim) {
        history.replaceState(null, "", location.pathname || "/");
      }
    }
    initSendView(client, initialBuyClaim);
  }
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  bootstrap();
}
