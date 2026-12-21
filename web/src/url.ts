// URL fragment handling, canonical base64url DEK encoding/decoding,
// and fragment-stripping API URL builder (docs/FORMAT.md §8).

export const DEK_BYTES = 32;
export const DEK_BASE64URL_LEN = 43;
export const DROP_ID_RE = /^[A-Za-z0-9_-]{22}$/;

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

export type ReceiveParseResult =
  | { ok: true; dropId: string; key: Uint8Array }
  | { ok: false; error: string };

/**
 * Parses `/d/<drop_id>` and `#<base64url(DEK)>` into validated dropId + 32-byte key.
 */
export function parseReceiveLocation(
  pathname: string,
  hash: string
): ReceiveParseResult {
  const match = /^\/d\/([A-Za-z0-9_-]{22})$/.exec(pathname);
  if (!match) {
    return { ok: false, error: "Invalid drop link." };
  }
  const dropId = match[1];
  const rawFrag = hash.startsWith("#") ? hash.slice(1) : hash;
  if (rawFrag.length === 0) {
    return {
      ok: false,
      error: "Missing decryption key in link fragment.",
    };
  }
  if (rawFrag.length !== DEK_BASE64URL_LEN) {
    return {
      ok: false,
      error: "Malformed decryption key in link fragment.",
    };
  }
  const key = base64UrlDecode(rawFrag);
  if (!key || key.length !== DEK_BYTES) {
    return {
      ok: false,
      error: "Malformed decryption key in link fragment.",
    };
  }
  return { ok: true, dropId, key };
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
  keyBytes: Uint8Array
): string {
  const cleanOrigin = origin.split("#")[0].replace(/\/+$/, "");
  return `${cleanOrigin}/d/${dropId}#${base64UrlEncode(keyBytes)}`;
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
