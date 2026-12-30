// URL fragment handling, canonical base64url DEK encoding/decoding,
// and fragment-stripping API URL builder (docs/FORMAT.md §8).

import { t } from "./i18n";

export const DEK_BYTES = 32;
export const DEK_BASE64URL_LEN = 43;
export const PW_SALT_BYTES = 16;
export const PW_SALT_BASE64URL_LEN = 22;
export const WRAPPED_DEK_BYTES = 48;
export const WRAPPED_DEK_BASE64URL_LEN = 64;
export const MAX_FILENAME_BYTES = 100;
export const DROP_ID_RE = /^[A-Za-z0-9_-]{22}$/;

const WINDOWS_RESERVED_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;
const FORBIDDEN_FILENAME_CHARS_RE = /[<>:"|?*]/;
// C0 (U+0000..=U+001F), DEL (U+007F), C1 (U+0080..=U+009F), and Unicode bidi
// control characters (ALM, LRM, RLM, LRE..RLO, LRI..PDI).
const CONTROL_AND_BIDI_RE =
  /[\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;

const B64URL_ALPHA =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

export function base64UrlEncode(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out +=
      B64URL_ALPHA[(n >>> 18) & 63] +
      B64URL_ALPHA[(n >>> 12) & 63] +
      B64URL_ALPHA[(n >>> 6) & 63] +
      B64URL_ALPHA[n & 63];
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i] << 16;
    out += B64URL_ALPHA[(n >>> 18) & 63] + B64URL_ALPHA[(n >>> 12) & 63];
  } else if (rem === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out +=
      B64URL_ALPHA[(n >>> 18) & 63] +
      B64URL_ALPHA[(n >>> 12) & 63] +
      B64URL_ALPHA[(n >>> 6) & 63];
  }
  return out;
}

export function base64UrlDecode(input: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    return null;
  }
  const rem = input.length % 4;
  if (rem === 1) {
    return null;
  }
  const outLen = Math.floor((input.length * 3) / 4);
  const out = new Uint8Array(outLen);
  let o = 0;

  for (let i = 0; i < input.length; i += 4) {
    const c0 = B64URL_ALPHA.indexOf(input[i]);
    const c1 = B64URL_ALPHA.indexOf(input[i + 1]);
    const c2 = i + 2 < input.length ? B64URL_ALPHA.indexOf(input[i + 2]) : 0;
    const c3 = i + 3 < input.length ? B64URL_ALPHA.indexOf(input[i + 3]) : 0;
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) {
      return null;
    }
    const n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[o++] = (n >>> 16) & 0xff;
    if (i + 2 < input.length) out[o++] = (n >>> 8) & 0xff;
    if (i + 3 < input.length) out[o++] = n & 0xff;
  }

  // Enforce canonical encoding (no non-zero trailing bits)
  if (base64UrlEncode(out) !== input) {
    return null;
  }
  return out;
}

export interface FragmentKey {
  kind: "unprotected";
  dek: Uint8Array;
}

export interface ProtectedFragment {
  kind: "protected";
  salt: Uint8Array;
  wrappedDek: Uint8Array;
}

export type ParsedFragment = FragmentKey | ProtectedFragment;

export type ReceiveParseResult =
  | { ok: true; dropId: string; key: ParsedFragment; filename: string | null }
  | { ok: false; error: string };

/**
 * Strictly parses the key part of a URL fragment as either:
 * - Unprotected 43-char canonical base64url DEK (32 bytes), or
 * - Password-protected `p1.<salt(22)>.<wrapped_dek(64)>`.
 * Throws on unknown `p<N>.` versions or malformed encodings.
 */
export function parseFragmentKey(part: string): ParsedFragment {
  if (part.length === 0) {
    throw new Error(t("error.missing_key"));
  }
  if (part.startsWith("p1.")) {
    const segs = part.split(".");
    if (segs.length !== 3) {
      throw new Error(t("error.malformed_key"));
    }
    const [, saltB64, wrappedB64] = segs;
    if (
      saltB64.length !== PW_SALT_BASE64URL_LEN ||
      wrappedB64.length !== WRAPPED_DEK_BASE64URL_LEN
    ) {
      throw new Error(t("error.malformed_key"));
    }
    const salt = base64UrlDecode(saltB64);
    const wrappedDek = base64UrlDecode(wrappedB64);
    if (
      !salt ||
      salt.length !== PW_SALT_BYTES ||
      !wrappedDek ||
      wrappedDek.length !== WRAPPED_DEK_BYTES
    ) {
      throw new Error(t("error.malformed_key"));
    }
    return { kind: "protected", salt, wrappedDek };
  }
  if (/^p\d+\./.test(part)) {
    throw new Error(t("error.unsupported_version"));
  }
  if (part.length !== DEK_BASE64URL_LEN) {
    throw new Error(t("error.malformed_key"));
  }
  const dek = base64UrlDecode(part);
  if (!dek || dek.length !== DEK_BYTES) {
    throw new Error(t("error.malformed_key"));
  }
  return { kind: "unprotected", dek };
}

/**
 * Sanitizes an untrusted filename to a safe basename (<= 100 UTF-8 bytes),
 * preserving the original extension. Returns null if invalid/empty.
 */
export function sanitizeFilename(raw: string): string | null {
  // Basename only: strip everything up to the last '/' or '\'
  const lastSlash = Math.max(raw.lastIndexOf("/"), raw.lastIndexOf("\\"));
  let name = lastSlash >= 0 ? raw.slice(lastSlash + 1) : raw;

  // Strip C0/C1 control characters and Unicode bidi control characters
  name = name.replace(CONTROL_AND_BIDI_RE, "");

  // Trim leading/trailing whitespace and dots
  let prev = "";
  while (name !== prev) {
    prev = name;
    name = name.trim().replace(/^\.+|\.+$/g, "");
  }

  // Reject empty, path-traversal sequences, or forbidden cross-platform filename chars
  if (
    name.length === 0 ||
    name.includes("..") ||
    FORBIDDEN_FILENAME_CHARS_RE.test(name)
  ) {
    return null;
  }

  // Reject Windows reserved device names (including trailing spaces on stem, e.g. "CON .txt")
  const dotIdx = name.indexOf(".");
  const stem = (dotIdx >= 0 ? name.slice(0, dotIdx) : name).trimEnd();
  if (WINDOWS_RESERVED_RE.test(stem)) {
    return null;
  }

  // Enforce 100-byte UTF-8 cap
  const utf8 = new TextEncoder().encode(name);
  if (utf8.length === 0 || utf8.length > MAX_FILENAME_BYTES) {
    return null;
  }

  return name;
}

/**
 * Encodes a filename basename for `&n=<base64url(filename)>`.
 * Returns null if invalid or > 100 UTF-8 bytes (caller omits `&n=`).
 */
export function encodeFilenameParam(rawName: string): string | null {
  const safe = sanitizeFilename(rawName);
  if (!safe) return null;
  const utf8 = new TextEncoder().encode(safe);
  if (utf8.length === 0 || utf8.length > MAX_FILENAME_BYTES) {
    return null;
  }
  return base64UrlEncode(utf8);
}

/**
 * Decodes and sanitizes the `n` fragment parameter. Returns null on any error.
 */
export function decodeFilenameParam(encoded: string): string | null {
  if (!encoded) return null;
  const bytes = base64UrlDecode(encoded);
  if (!bytes || bytes.length === 0 || bytes.length > MAX_FILENAME_BYTES) {
    return null;
  }
  try {
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return sanitizeFilename(decoded);
  } catch {
    return null;
  }
}

/**
 * Parses `/d/<drop_id>` and `#<base64url(DEK)>` (with optional `&n=<base64url(filename)>`)
 * into validated dropId + 32-byte key + optional sanitized filename.
 */
export function parseReceiveLocation(
  pathname: string,
  hash: string
): ReceiveParseResult {
  const match = /^\/d\/([A-Za-z0-9_-]{22})$/.exec(pathname);
  if (!match) {
    return { ok: false, error: t("error.invalid_link") };
  }
  const dropId = match[1];
  const rawFrag = hash.startsWith("#") ? hash.slice(1) : hash;
  if (rawFrag.length === 0) {
    return {
      ok: false,
      error: t("error.missing_key"),
    };
  }

  const parts = rawFrag.split("&");
  const keyPart = parts[0];
  let key: ParsedFragment;
  try {
    key = parseFragmentKey(keyPart);
  } catch (err) {
    return {
      ok: false,
      error:
        err instanceof Error
          ? err.message
          : t("error.malformed_key"),
    };
  }

  let filename: string | null = null;
  for (let i = 1; i < parts.length; i++) {
    if (parts[i].startsWith("n=")) {
      filename = decodeFilenameParam(parts[i].slice(2));
      break;
    }
  }

  return { ok: true, dropId, key, filename };
}

/**
 * Builds an API URL guaranteed NEVER to include a URL fragment (`#...`).
 */
export function buildApiUrl(baseOrigin: string, path: string): string {
  const cleanOrigin = baseOrigin.split("#")[0].replace(/\/+$/, "");
  const cleanPath = path.split("#")[0];
  const normalizedPath = cleanPath.startsWith("/") ? cleanPath : `/${cleanPath}`;
  const url = new URL(normalizedPath, `${cleanOrigin}/`);
  url.hash = "";
  return url.toString();
}

export function buildShareUrl(
  origin: string,
  dropId: string,
  keyBytes: Uint8Array,
  filename?: string
): string {
  const cleanOrigin = origin.split("#")[0].replace(/\/+$/, "");
  const base = `${cleanOrigin}/d/${dropId}#${base64UrlEncode(keyBytes)}`;
  if (filename) {
    const encodedName = encodeFilenameParam(filename);
    if (encodedName) {
      return `${base}&n=${encodedName}`;
    }
  }
  return base;
}

export function buildProtectedShareUrl(
  origin: string,
  dropId: string,
  salt: Uint8Array,
  wrappedDek: Uint8Array,
  filename?: string
): string {
  const cleanOrigin = origin.split("#")[0].replace(/\/+$/, "");
  const base = `${cleanOrigin}/d/${dropId}#p1.${base64UrlEncode(salt)}.${base64UrlEncode(wrappedDek)}`;
  if (filename) {
    const encodedName = encodeFilenameParam(filename);
    if (encodedName) {
      return `${base}&n=${encodedName}`;
    }
  }
  return base;
}

export function defaultFilename(dropId: string): string {
  return `nulldrop-${dropId.slice(0, 8)}.bin`;
}

export function shouldStripReceiveFragment(
  pathname: string,
  hash: string
): boolean {
  return pathname.startsWith("/d/") && hash.length > 0;
}

export function zeroize(buf: Uint8Array): void {
  buf.fill(0);
}
