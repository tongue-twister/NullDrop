// Pure-TypeScript RFC 9474 RSABSSA-SHA384-PSS-Randomized client,
// canonical RSA-2048 SPKI DER validator, ndc1. token / .ndcredits passbook
// parser/formatter, and PURB v2 credit math (zero external packages).

import { base64UrlDecode, base64UrlEncode } from "./url";

export const RSA_2048_SPKI_DER_BYTES = 294;
export const RSA_2048_MODULUS_BYTES = 256;
export const RSA_EXPONENT = 65537n;

export const CREDIT_UNIT_BYTES = 268_435_456; // 256 MiB (0.25 GiB)
export const CREDIT_TTL_LONG_THRESHOLD_SECS = 30 * 86_400; // 30 days
export const CREDIT_TTL_LONG_MULTIPLIER = 2;
export const MAX_CREDITS_PER_REQUEST = 64;

/**
 * Format a credit count as human-friendly GiB (e.g. `5.0 GiB`, `4.5 GiB`, `0.25 GiB`).
 */
export function formatCreditsAsGib(
  count: number,
  unitBytes = CREDIT_UNIT_BYTES
): string {
  if (!Number.isFinite(count) || count <= 0) {
    return "0 GiB";
  }
  const gib = (count * unitBytes) / 1_073_741_824;
  const rounded = Math.round(gib * 100) / 100;
  const text = Number.isInteger(rounded * 2)
    ? rounded.toFixed(1)
    : String(rounded);
  return `${text} GiB`;
}

export const CREDIT_MSG_BYTES = 64; // 32B msg_randomizer || 32B secret
export const CREDIT_SIG_BYTES = 256;
export const CREDIT_TOKEN_LEN = 442; // ndc1.<YYYY-MM>.<86>.<342>

const KID_RE = /^\d{4}-\d{2}$/;

const RSA_2048_SPKI_PREFIX = new Uint8Array([
  0x30, 0x82, 0x01, 0x22, // SEQUENCE (290 bytes)
  0x30, 0x0d, // SEQUENCE (13 bytes) AlgorithmIdentifier
  0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, // rsaEncryption
  0x05, 0x00, // NULL
  0x03, 0x82, 0x01, 0x0f, 0x00, // BIT STRING (271 bytes, 0 unused bits)
]);

const RSA_2048_PKCS1_PREFIX = new Uint8Array([
  0x30, 0x82, 0x01, 0x0a, // SEQUENCE (266 bytes)
  0x02, 0x82, 0x01, 0x01, 0x00, // INTEGER (257 bytes, leading 0x00 sign byte)
]);

const RSA_EXPONENT_65537_DER = new Uint8Array([0x02, 0x03, 0x01, 0x00, 0x01]);

function toArrayBufferView(u8: Uint8Array): Uint8Array<ArrayBuffer> {
  if (u8.buffer instanceof ArrayBuffer) {
    return u8 as Uint8Array<ArrayBuffer>;
  }
  const copy = new Uint8Array(u8.byteLength);
  copy.set(u8);
  return copy;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function bytesToBigInt(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = 0; i < bytes.length; i++) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

export function bigIntToBytes(val: bigint, len: number): Uint8Array {
  if (val < 0n) {
    throw new Error("Negative BigInt");
  }
  const out = new Uint8Array(len);
  let v = val;
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (v !== 0n) {
    throw new Error("BigInt overflows target byte length");
  }
  return out;
}

export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  if (mod <= 0n) {
    throw new Error("Modulus must be positive");
  }
  if (mod === 1n) return 0n;
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % mod;
    }
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

export function gcd(a: bigint, b: bigint): bigint {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x;
}

export function modInverse(a: bigint, m: bigint): bigint {
  let oldR = ((a % m) + m) % m;
  let r = m;
  let oldS = 1n;
  let s = 0n;
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  if (oldR !== 1n) {
    throw new Error("Value is not invertible modulo n");
  }
  return ((oldS % m) + m) % m;
}

export interface ParsedRsa2048Key {
  n: bigint;
  e: bigint;
  spkiDer: Uint8Array;
}

/**
 * Strictly parses a canonical 294-byte RSA-2048 SubjectPublicKeyInfo DER,
 * rejecting non-2048-bit moduli, even moduli, non-canonical DER, and e != 65537.
 */
export function parseRsa2048SpkiDer(spkiDer: Uint8Array): ParsedRsa2048Key {
  if (spkiDer.length !== RSA_2048_SPKI_DER_BYTES) {
    throw new Error(
      `RSA SPKI DER must be exact ${RSA_2048_SPKI_DER_BYTES} bytes (got ${spkiDer.length})`
    );
  }
  if (!bytesEqual(spkiDer.subarray(0, 24), RSA_2048_SPKI_PREFIX)) {
    throw new Error("Invalid RSA-2048 SPKI DER header");
  }
  const pkcs1 = spkiDer.subarray(24, 294);
  if (!bytesEqual(pkcs1.subarray(0, 9), RSA_2048_PKCS1_PREFIX)) {
    throw new Error("Invalid RSA-2048 PKCS#1 header");
  }
  const modulus = pkcs1.subarray(9, 265);
  if ((modulus[0] & 0x80) === 0) {
    throw new Error("RSA modulus is not exact 2048 bits");
  }
  if ((modulus[255] & 0x01) === 0) {
    throw new Error("RSA modulus must be odd");
  }
  if (!bytesEqual(pkcs1.subarray(265, 270), RSA_EXPONENT_65537_DER)) {
    throw new Error("RSA public exponent must be 65537");
  }
  return {
    n: bytesToBigInt(modulus),
    e: RSA_EXPONENT,
    spkiDer: new Uint8Array(spkiDer),
  };
}

export function parseRsa2048SpkiB64(spkiB64: string): ParsedRsa2048Key {
  const der = base64UrlDecode(spkiB64);
  if (!der) {
    throw new Error("Invalid unpadded base64url RSA SPKI");
  }
  return parseRsa2048SpkiDer(der);
}

async function sha384(data: Uint8Array): Promise<Uint8Array> {
  const buf = await crypto.subtle.digest("SHA-384", toArrayBufferView(data));
  return new Uint8Array(buf);
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", toArrayBufferView(data));
  const bytes = new Uint8Array(buf);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export async function mgf1Sha384(
  seed: Uint8Array,
  maskLen: number
): Promise<Uint8Array> {
  const hLen = 48;
  const out = new Uint8Array(maskLen);
  const input = new Uint8Array(seed.length + 4);
  input.set(seed, 0);
  const view = new DataView(input.buffer);

  let offset = 0;
  let counter = 0;
  while (offset < maskLen) {
    view.setUint32(seed.length, counter, false);
    const block = await sha384(input);
    const take = Math.min(hLen, maskLen - offset);
    out.set(block.subarray(0, take), offset);
    offset += take;
    counter += 1;
  }
  return out;
}

export async function emsaPssEncodeSha384(
  preparedMsg: Uint8Array,
  emBits: number,
  salt: Uint8Array
): Promise<Uint8Array> {
  const hLen = 48;
  const sLen = 48;
  if (salt.length !== sLen) {
    throw new Error(`PSS salt must be ${sLen} bytes`);
  }
  const emLen = Math.ceil(emBits / 8);
  if (emLen < hLen + sLen + 2) {
    throw new Error("Encoding error: emLen too small");
  }

  const mHash = await sha384(preparedMsg);

  // M' = 0x00*8 || mHash(48) || salt(48)
  const mPrime = new Uint8Array(8 + hLen + sLen);
  mPrime.set(mHash, 8);
  mPrime.set(salt, 8 + hLen);
  const h = await sha384(mPrime);

  const psLen = emLen - sLen - hLen - 2;
  const db = new Uint8Array(psLen + 1 + sLen);
  db[psLen] = 0x01;
  db.set(salt, psLen + 1);

  const dbMask = await mgf1Sha384(h, db.length);
  const maskedDb = new Uint8Array(db.length);
  for (let i = 0; i < db.length; i++) {
    maskedDb[i] = db[i] ^ dbMask[i];
  }
  const unusedTopBits = 8 * emLen - emBits;
  if (unusedTopBits > 0) {
    maskedDb[0] &= 0xff >>> unusedTopBits;
  }

  const em = new Uint8Array(emLen);
  em.set(maskedDb, 0);
  em.set(h, maskedDb.length);
  em[emLen - 1] = 0xbc;
  return em;
}

export interface BlindedMessageState {
  preparedMsg: Uint8Array;
  randomizer: Uint8Array;
  secret: Uint8Array;
  rInv: Uint8Array;
  blindedMsg: Uint8Array;
  blindedMsgB64: string;
}

function randomScalarCoprime(n: bigint): bigint {
  const buf = new Uint8Array(RSA_2048_MODULUS_BYTES);
  while (true) {
    crypto.getRandomValues(buf);
    const r = bytesToBigInt(buf);
    if (r > 1n && r < n && gcd(r, n) === 1n) {
      buf.fill(0);
      return r;
    }
  }
}

export async function blindMessage(
  spkiOrKey: Uint8Array | ParsedRsa2048Key,
  opts?: {
    randomizer?: Uint8Array;
    secret?: Uint8Array;
    salt?: Uint8Array;
    r?: bigint;
  }
): Promise<BlindedMessageState> {
  const parsed =
    spkiOrKey instanceof Uint8Array ? parseRsa2048SpkiDer(spkiOrKey) : spkiOrKey;
  const { n, e } = parsed;

  const randomizer = new Uint8Array(32);
  if (opts?.randomizer) {
    if (opts.randomizer.length !== 32) throw new Error("randomizer must be 32 bytes");
    randomizer.set(opts.randomizer);
  } else {
    crypto.getRandomValues(randomizer);
  }

  const secret = new Uint8Array(32);
  if (opts?.secret) {
    if (opts.secret.length !== 32) throw new Error("secret must be 32 bytes");
    secret.set(opts.secret);
  } else {
    crypto.getRandomValues(secret);
  }

  const preparedMsg = new Uint8Array(CREDIT_MSG_BYTES);
  preparedMsg.set(randomizer, 0);
  preparedMsg.set(secret, 32);

  const salt = new Uint8Array(48);
  let m = 0n;
  for (let attempt = 0; attempt < 16; attempt++) {
    if (opts?.salt) {
      if (opts.salt.length !== 48) throw new Error("salt must be 48 bytes");
      salt.set(opts.salt);
    } else {
      crypto.getRandomValues(salt);
    }
    const em = await emsaPssEncodeSha384(preparedMsg, 2047, salt);
    m = bytesToBigInt(em);
    if (m > 0n && m < n && gcd(m, n) === 1n) {
      break;
    }
    if (opts?.salt) {
      throw new Error("Encoded PSS message is not coprime to RSA modulus");
    }
    m = 0n;
  }
  salt.fill(0);
  if (m === 0n) {
    throw new Error("Failed to produce valid PSS-encoded message");
  }

  let r: bigint;
  if (opts?.r !== undefined) {
    r = opts.r;
    if (r <= 1n || r >= n || gcd(r, n) !== 1n) {
      throw new Error("Blinding factor r must be in (1, n) and coprime to n");
    }
  } else {
    r = randomScalarCoprime(n);
  }

  const rInv = modInverse(r, n);
  const rPowE = modPow(r, e, n);
  const blinded = (m * rPowE) % n;
  if (blinded <= 1n || blinded >= n) {
    throw new Error("Blinded message out of range");
  }

  const blindedMsg = bigIntToBytes(blinded, RSA_2048_MODULUS_BYTES);
  const blindedMsgB64 = base64UrlEncode(blindedMsg);
  return {
    preparedMsg,
    randomizer,
    secret,
    rInv: bigIntToBytes(rInv, RSA_2048_MODULUS_BYTES),
    blindedMsg,
    blindedMsgB64,
  };
}

export async function unblindAndVerify(
  spkiOrKey: Uint8Array | ParsedRsa2048Key,
  preparedMsg: Uint8Array,
  rInvBytes: Uint8Array,
  blindSigBytes: Uint8Array
): Promise<Uint8Array> {
  const parsed =
    spkiOrKey instanceof Uint8Array ? parseRsa2048SpkiDer(spkiOrKey) : spkiOrKey;
  if (preparedMsg.length !== CREDIT_MSG_BYTES) {
    throw new Error(`preparedMsg must be ${CREDIT_MSG_BYTES} bytes`);
  }
  if (rInvBytes.length !== RSA_2048_MODULUS_BYTES) {
    throw new Error(`rInv must be ${RSA_2048_MODULUS_BYTES} bytes`);
  }
  if (blindSigBytes.length !== RSA_2048_MODULUS_BYTES) {
    throw new Error(`blindSig must be ${RSA_2048_MODULUS_BYTES} bytes`);
  }

  const z = bytesToBigInt(blindSigBytes);
  if (z >= parsed.n) {
    throw new Error("Blind signature >= RSA modulus");
  }
  const rInv = bytesToBigInt(rInvBytes);
  const s = (z * rInv) % parsed.n;
  const sigBytes = bigIntToBytes(s, RSA_2048_MODULUS_BYTES);

  // Verify locally with WebCrypto RSA-PSS SHA-384 (saltLength: 48).
  // NEVER call WebCrypto Ed25519 here.
  const verifyKey = await crypto.subtle.importKey(
    "spki",
    toArrayBufferView(parsed.spkiDer),
    { name: "RSA-PSS", hash: "SHA-384" },
    false,
    ["verify"]
  );
  const valid = await crypto.subtle.verify(
    { name: "RSA-PSS", saltLength: 48 },
    verifyKey,
    toArrayBufferView(sigBytes),
    toArrayBufferView(preparedMsg)
  );
  if (!valid) {
    throw new Error("RSA-PSS signature verification failed after unblinding");
  }
  return sigBytes;
}

export function isValidKid(kid: string): boolean {
  if (!KID_RE.test(kid)) return false;
  const year = Number.parseInt(kid.slice(0, 4), 10);
  const month = Number.parseInt(kid.slice(5, 7), 10);
  return year >= 2020 && year <= 2100 && month >= 1 && month <= 12;
}

export function isValidEpochCertFormat(cert: string): boolean {
  const parts = cert.split(".");
  if (parts.length !== 3 || parts[0] !== "ndec1") {
    return false;
  }
  if (!parts[1] || !parts[2]) return false;
  const payloadBytes = base64UrlDecode(parts[1]);
  const sigBytes = base64UrlDecode(parts[2]);
  return Boolean(payloadBytes && sigBytes && sigBytes.length === 64);
}

export interface VendingEpochPublic {
  kid: string;
  expires_at: string;
  rsa_spki_b64: string;
  spki_sha256: string;
  cert: string;
}

export interface RelayEpochPublic {
  kid: string;
  spki_sha256: string;
}

export interface VerifiedWebEpoch {
  kid: string;
  parsedKey: ParsedRsa2048Key;
  spkiSha256: string;
  cert: string;
}

/**
 * Validates the vending RSA-2048 SPKI DER, checks its SHA-256 fingerprint,
 * checks EpochKeyCert format/fields (without calling WebCrypto Ed25519),
 * and cross-checks against the relay's pinned `/v1/credits/epochs` list
 * to defeat key-tagging attacks.
 */
export async function crossCheckEpochKeys(
  vendingEpoch: VendingEpochPublic,
  relayEpochs: ReadonlyArray<RelayEpochPublic>
): Promise<VerifiedWebEpoch> {
  if (!isValidKid(vendingEpoch.kid)) {
    throw new Error(`Invalid epoch kid: ${vendingEpoch.kid}`);
  }
  if (!isValidEpochCertFormat(vendingEpoch.cert)) {
    throw new Error("Invalid epoch certificate format");
  }
  const certParts = vendingEpoch.cert.split(".");
  const certPayloadBytes = base64UrlDecode(certParts[1]);
  if (!certPayloadBytes) {
    throw new Error("Invalid epoch certificate payload");
  }
  let certPayload: { v?: unknown; kid?: unknown; rsa_spki_b64?: unknown };
  try {
    certPayload = JSON.parse(new TextDecoder().decode(certPayloadBytes)) as {
      v?: unknown;
      kid?: unknown;
      rsa_spki_b64?: unknown;
    };
  } catch {
    throw new Error("Invalid epoch certificate JSON");
  }
  if (
    certPayload.v !== 1 ||
    certPayload.kid !== vendingEpoch.kid ||
    certPayload.rsa_spki_b64 !== vendingEpoch.rsa_spki_b64
  ) {
    throw new Error("Epoch certificate payload does not match vending epoch metadata");
  }

  const parsedKey = parseRsa2048SpkiB64(vendingEpoch.rsa_spki_b64);
  const actualSha256 = await sha256Hex(parsedKey.spkiDer);
  if (actualSha256 !== vendingEpoch.spki_sha256.toLowerCase()) {
    throw new Error("Epoch SPKI SHA-256 does not match vending metadata");
  }

  const pinnedOnRelay = relayEpochs.find((e) => e.kid === vendingEpoch.kid);
  if (
    pinnedOnRelay &&
    pinnedOnRelay.spki_sha256.toLowerCase() !== actualSha256
  ) {
    throw new Error(
      `Epoch key mismatch between vending and relay for ${vendingEpoch.kid} (possible key-tagging)`
    );
  }

  return {
    kid: vendingEpoch.kid,
    parsedKey,
    spkiSha256: actualSha256,
    cert: vendingEpoch.cert,
  };
}

export interface ParsedCreditToken {
  kid: string;
  preparedMsg: Uint8Array;
  sig: Uint8Array;
  raw: string;
}

export function formatCreditToken(
  kid: string,
  preparedMsg: Uint8Array,
  sig: Uint8Array
): string {
  if (!isValidKid(kid)) {
    throw new Error(`Invalid epoch kid: ${kid}`);
  }
  if (preparedMsg.length !== CREDIT_MSG_BYTES) {
    throw new Error(`preparedMsg must be ${CREDIT_MSG_BYTES} bytes`);
  }
  if (sig.length !== CREDIT_SIG_BYTES) {
    throw new Error(`sig must be ${CREDIT_SIG_BYTES} bytes`);
  }
  const tok = `ndc1.${kid}.${base64UrlEncode(preparedMsg)}.${base64UrlEncode(sig)}`;
  if (tok.length !== CREDIT_TOKEN_LEN) {
    throw new Error("Unexpected credit token length");
  }
  return tok;
}

export function parseCreditToken(token: string): ParsedCreditToken {
  const raw = token.trim();
  if (raw.length !== CREDIT_TOKEN_LEN) {
    throw new Error("Credit token must be 442 characters");
  }
  const parts = raw.split(".");
  if (parts.length !== 4 || parts[0] !== "ndc1") {
    throw new Error("Invalid credit token prefix");
  }
  const [, kid, msgB64, sigB64] = parts;
  if (!isValidKid(kid)) {
    throw new Error(`Invalid credit token epoch kid: ${kid}`);
  }
  if (msgB64.length !== 86 || sigB64.length !== 342) {
    throw new Error("Invalid credit token segment lengths");
  }
  const preparedMsg = base64UrlDecode(msgB64);
  const sig = base64UrlDecode(sigB64);
  if (
    !preparedMsg ||
    preparedMsg.length !== CREDIT_MSG_BYTES ||
    !sig ||
    sig.length !== CREDIT_SIG_BYTES
  ) {
    throw new Error("Invalid base64url encoding in credit token");
  }
  return { kid, preparedMsg, sig, raw };
}

export interface CreditPassbook {
  credits: string[];
  epochCerts: Record<string, string>;
}

export function parsePassbook(text: string): CreditPassbook {
  const lines = text.split(/\r?\n/);
  const seen = new Set<string>();
  const credits: string[] = [];
  const epochCerts: Record<string, string> = {};

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (trimmed.length === 0) continue;
    if (trimmed.startsWith("#")) {
      const certPrefix = "# epoch_cert:";
      if (trimmed.startsWith(certPrefix)) {
        const rest = trimmed.slice(certPrefix.length);
        const colonIdx = rest.indexOf(":");
        if (colonIdx > 0) {
          const kid = rest.slice(0, colonIdx).trim();
          const cert = rest.slice(colonIdx + 1).trim();
          if (isValidKid(kid) && isValidEpochCertFormat(cert)) {
            epochCerts[kid] = cert;
          }
        }
      }
      continue;
    }
    const parsed = parseCreditToken(trimmed);
    if (!seen.has(parsed.raw)) {
      seen.add(parsed.raw);
      credits.push(parsed.raw);
    }
  }

  return { credits, epochCerts };
}

/**
 * Select the preferred active epoch matching CLI's `choose_preferred_epoch`:
 * 1. Current UTC month (`YYYY-MM`) if active
 * 2. Else earliest active epoch `>= currentYm`
 * 3. Else latest active epoch
 */
export function choosePreferredEpoch<T extends { kid: string }>(
  epochs: readonly T[],
  nowUtc: Date = new Date()
): T | null {
  if (epochs.length === 0) return null;
  const year = nowUtc.getUTCFullYear();
  const month = String(nowUtc.getUTCMonth() + 1).padStart(2, "0");
  const currentYm = `${year}-${month}`;

  const exact = epochs.find((e) => e.kid === currentYm);
  if (exact) return exact;

  const sorted = [...epochs].sort((a, b) => a.kid.localeCompare(b.kid));
  const future = sorted.find((e) => e.kid >= currentYm);
  if (future) return future;

  return sorted[sorted.length - 1] ?? null;
}

export function formatPassbook(
  credits: readonly string[],
  epochCerts: Readonly<Record<string, string>> = {}
): string {
  const lines: string[] = ["# NullDrop Quota Credits"];
  const kidsPresent: string[] = [];
  const seenKids = new Set<string>();
  for (const tok of credits) {
    const parsed = parseCreditToken(tok);
    if (!seenKids.has(parsed.kid)) {
      seenKids.add(parsed.kid);
      kidsPresent.push(parsed.kid);
    }
  }
  for (const kid of kidsPresent) {
    const cert = epochCerts[kid];
    if (cert && isValidEpochCertFormat(cert)) {
      lines.push(`# epoch_cert:${kid}:${cert}`);
    }
  }
  for (const tok of credits) {
    lines.push(tok);
  }
  return `${lines.join("\n")}\n`;
}

/**
 * Exact v2 PURB-padded wire size matching `crates/relay/src/credits.rs::exact_purb_wire_v2`.
 */
export function exactPurbWireV2(plaintextBytes: number): number {
  if (!Number.isFinite(plaintextBytes) || plaintextBytes < 0) {
    return 0;
  }
  const HEADER = 40n;
  const CHUNK = 65_536n;
  const TAG = 16n;
  const FRAME_MAX = CHUNK + TAG;
  const V2_PREFIX = 12n + 4096n;
  const unpaddedLen = V2_PREFIX + BigInt(Math.ceil(plaintextBytes));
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

export function ttlMultiplierForSecs(
  ttlSecs: number | undefined,
  longMultiplier = CREDIT_TTL_LONG_MULTIPLIER
): number {
  if (
    ttlSecs !== undefined &&
    Number.isFinite(ttlSecs) &&
    ttlSecs > CREDIT_TTL_LONG_THRESHOLD_SECS
  ) {
    return longMultiplier;
  }
  return 1;
}

export function unitsForWireBytes(
  wireBytes: number,
  unitBytes = CREDIT_UNIT_BYTES
): number {
  if (!Number.isFinite(wireBytes) || wireBytes <= 0) {
    return 1;
  }
  let g = Math.max(1, Math.floor(wireBytes / unitBytes));
  while (exactPurbWireV2(g * unitBytes) < wireBytes) {
    g += 1;
  }
  while (g > 1 && exactPurbWireV2((g - 1) * unitBytes) >= wireBytes) {
    g -= 1;
  }
  return g;
}

export function creditsRequired(
  wireBytes: number,
  ttlSecs: number | undefined,
  unitBytes = CREDIT_UNIT_BYTES,
  longMultiplier = CREDIT_TTL_LONG_MULTIPLIER
): number {
  return (
    unitsForWireBytes(wireBytes, unitBytes) *
    ttlMultiplierForSecs(ttlSecs, longMultiplier)
  );
}

export function maxGibForDrop(
  maxCreditsPerDrop: number,
  longMultiplier = CREDIT_TTL_LONG_MULTIPLIER
): number {
  if (!Number.isFinite(maxCreditsPerDrop) || maxCreditsPerDrop <= 0) {
    return 0;
  }
  return Math.floor(maxCreditsPerDrop / Math.max(1, longMultiplier));
}

export function checkSufficientBalance(
  walletCreditsCount: number,
  wireBytes: number,
  ttlSecs: number | undefined,
  unitBytes = CREDIT_UNIT_BYTES,
  longMultiplier = CREDIT_TTL_LONG_MULTIPLIER
): { ok: boolean; required: number; available: number } {
  const required = creditsRequired(wireBytes, ttlSecs, unitBytes, longMultiplier);
  return {
    ok: walletCreditsCount >= required,
    required,
    available: walletCreditsCount,
  };
}

export interface CreditRequestBatch {
  credits: string[];
  epochCert?: string;
  unpinnedKid?: string;
}

function tokenKid(tok: string): string {
  return tok.split(".")[1] ?? "";
}

/**
 * Selects `count` credits from `walletCredits` grouped into request batches
 * satisfying:
 * - each batch has `<= maxPerRequest` (64) credits
 * - each batch references at most ONE unpinned `kid` (not in `pinnedKids`)
 *
 * When `singleRequest` is true (used for initial `POST /v1/drops`), enforces
 * that all `count` credits fit into a single request (<= 1 unpinned `kid`).
 */
export function selectCreditBatches(
  walletCredits: readonly string[],
  epochCerts: Readonly<Record<string, string>>,
  pinnedKids: ReadonlySet<string>,
  count: number,
  opts?: { maxPerRequest?: number; singleRequest?: boolean }
): CreditRequestBatch[] {
  if (count <= 0) return [];
  const maxPerRequest = opts?.maxPerRequest ?? MAX_CREDITS_PER_REQUEST;
  if (walletCredits.length < count) {
    throw new Error(
      `Insufficient credits: need ${count}, have ${walletCredits.length}`
    );
  }

  // Partition wallet credits: pinned first, then unpinned grouped by kid.
  const pinnedTokens: string[] = [];
  const unpinnedByKid = new Map<string, string[]>();
  for (const tok of walletCredits) {
    const kid = tokenKid(tok);
    if (pinnedKids.has(kid)) {
      pinnedTokens.push(tok);
    } else {
      const list = unpinnedByKid.get(kid) ?? [];
      list.push(tok);
      unpinnedByKid.set(kid, list);
    }
  }

  if (opts?.singleRequest) {
    if (count > maxPerRequest) {
      throw new Error(`Initial credit count ${count} exceeds ${maxPerRequest}`);
    }
    if (pinnedTokens.length >= count) {
      return [{ credits: pinnedTokens.slice(0, count) }];
    }
    // Combine all pinned tokens with tokens from a single unpinned kid (prefer one with epochCert).
    const sortedKids = Array.from(unpinnedByKid.entries()).sort((a, b) => {
      const aHasCert = epochCerts[a[0]] ? 1 : 0;
      const bHasCert = epochCerts[b[0]] ? 1 : 0;
      if (aHasCert !== bHasCert) return bHasCert - aHasCert;
      return b[1].length - a[1].length;
    });
    for (const [kid, toks] of sortedKids) {
      if (pinnedTokens.length + toks.length >= count) {
        const takePinned = Math.min(pinnedTokens.length, count);
        const takeUnpinned = count - takePinned;
        const selected = [
          ...pinnedTokens.slice(0, takePinned),
          ...toks.slice(0, takeUnpinned),
        ];
        return [
          {
            credits: selected,
            epochCert: takeUnpinned > 0 ? epochCerts[kid] : undefined,
            unpinnedKid: takeUnpinned > 0 ? kid : undefined,
          },
        ];
      }
    }
    throw new Error(
      "Cannot combine two unpinned epoch keys in initial drop creation; mint or load same-epoch credits, or pin an epoch first."
    );
  }

  // Multi-request batching: drain pinned tokens first in chunks of maxPerRequest,
  // then drain each unpinned kid group separately (<= 1 unpinned kid per request).
  const batches: CreditRequestBatch[] = [];
  let remainingNeeded = count;

  let pinnedIdx = 0;
  while (remainingNeeded > 0 && pinnedIdx < pinnedTokens.length) {
    const take = Math.min(
      remainingNeeded,
      maxPerRequest,
      pinnedTokens.length - pinnedIdx
    );
    batches.push({ credits: pinnedTokens.slice(pinnedIdx, pinnedIdx + take) });
    pinnedIdx += take;
    remainingNeeded -= take;
  }

  const sortedKids = Array.from(unpinnedByKid.entries()).sort((a, b) => {
    const aHasCert = epochCerts[a[0]] ? 1 : 0;
    const bHasCert = epochCerts[b[0]] ? 1 : 0;
    return bHasCert - aHasCert;
  });

  for (const [kid, toks] of sortedKids) {
    if (remainingNeeded <= 0) break;
    let idx = 0;
    while (remainingNeeded > 0 && idx < toks.length) {
      const take = Math.min(remainingNeeded, maxPerRequest, toks.length - idx);
      batches.push({
        credits: toks.slice(idx, idx + take),
        epochCert: epochCerts[kid],
        unpinnedKid: kid,
      });
      idx += take;
      remainingNeeded -= take;
    }
  }

  if (remainingNeeded > 0) {
    throw new Error(
      `Insufficient credits: short by ${remainingNeeded} credit(s)`
    );
  }
  return batches;
}
