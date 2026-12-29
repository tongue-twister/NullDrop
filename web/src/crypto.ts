// Hybrid WebCrypto AES-256-GCM engine backed by WASM STREAM framing.
//
// Security invariants (ADR-006 / Phase 19):
// - 100% of preamble validation, HKDF-SHA256, PURB padding, nonces, chunk
//   monotonicity, final_flag checks, and v1/v2 metadata parsing live in WASM.
// - Raw stream key bytes from deriveStreamKey() are imported into a
//   non-extractable CryptoKey (extractable = false) and immediately zeroized.
// - Framed plaintext buffers are zeroized immediately after encrypt.
// - Any WebCrypto decrypt failure calls opener.poison() and throws a generic
//   ChunkAuth error so subsequent calls fail closed.
// - When crypto.subtle is unavailable (e.g. non-HTTPS LAN HTTP), transparently
//   falls back to pure-WASM sealNextChunk() / openChunk().

import {
  deriveStreamKey as defaultDeriveStreamKey,
  StreamOpener as DefaultStreamOpener,
  StreamSealer as DefaultStreamSealer,
  StreamSealerV2 as DefaultStreamSealerV2,
} from "../../crates/crypto/pkg/nulldrop_crypto.js";

const CHUNK_AUTH_ERROR = "chunk authentication failed";
const NONCE_LEN = 12;

export interface WasmPreparedChunkLike {
  index(): number;
  isFinal(): boolean;
  includePreamble(): boolean;
  nonce(): Uint8Array;
  framedPlaintext(): Uint8Array;
  free(): void;
}

export interface WasmSealerLike {
  totalWireBytes(): number;
  totalChunks(): number;
  nextPlaintextNeeded(): number;
  isDone(): boolean;
  nextIsFinal(): boolean;
  preamble(): Uint8Array;
  prepareNextChunk(plaintext: Uint8Array): WasmPreparedChunkLike;
  sealNextChunk(plaintext: Uint8Array): Uint8Array;
  free(): void;
}

export interface WasmOpenerLike {
  preamble(): Uint8Array;
  poison(): void;
  prepareOpenChunk(index: number, frameLen: number, isFinal: boolean): Uint8Array;
  prepareOpenBatch(
    startIndex: number,
    frameLens: Uint32Array,
    finalFlags: Uint8Array
  ): Uint8Array;
  finishOpenChunk(
    index: number,
    plaintext: Uint8Array,
    isFinal: boolean
  ): Uint8Array;
  openChunk(index: number, frame: Uint8Array, isFinal: boolean): Uint8Array;
  isDone(): boolean;
  wireVersion(): number;
  metadataJson(): string | undefined;
  declaredLen(): number | undefined;
  free(): void;
}

export interface WasmCryptoBindings {
  deriveStreamKey(key: Uint8Array, preamble: Uint8Array): Uint8Array;
  StreamSealer: new (key: Uint8Array, totalPlaintextLen: number) => WasmSealerLike;
  StreamSealerV2: new (
    key: Uint8Array,
    totalPlaintextLen: number,
    metadataJson: string
  ) => WasmSealerLike;
  StreamOpener: new (key: Uint8Array, preamble: Uint8Array) => WasmOpenerLike;
}

export interface CryptoEngineOptions {
  /** Force pure-WASM AES-GCM even when crypto.subtle is available (for tests). */
  forceWasm?: boolean;
  /** Optional custom WASM bindings (used by Node unit tests). */
  wasm?: WasmCryptoBindings;
}

const DEFAULT_BINDINGS: WasmCryptoBindings = {
  deriveStreamKey: defaultDeriveStreamKey,
  StreamSealer: DefaultStreamSealer,
  StreamSealerV2: DefaultStreamSealerV2,
  StreamOpener: DefaultStreamOpener,
};

function toArrayBufferView(u8: Uint8Array): Uint8Array<ArrayBuffer> {
  if (u8.buffer instanceof ArrayBuffer) {
    return u8 as Uint8Array<ArrayBuffer>;
  }
  const copy = new Uint8Array(u8.byteLength);
  copy.set(u8);
  return copy;
}

/**
 * Returns true when native WebCrypto SubtleCrypto AES-GCM encrypt/decrypt is
 * available in the current execution context (HTTPS, localhost, or Node 22).
 */
export function isWebCryptoAesGcmAvailable(): boolean {
  return (
    typeof globalThis.crypto !== "undefined" &&
    typeof globalThis.crypto.subtle !== "undefined" &&
    typeof globalThis.crypto.subtle.importKey === "function" &&
    typeof globalThis.crypto.subtle.encrypt === "function" &&
    typeof globalThis.crypto.subtle.decrypt === "function"
  );
}

async function importNonExtractableAesGcmKey(
  rawStreamKey: Uint8Array,
  usage: "encrypt" | "decrypt"
): Promise<CryptoKey> {
  const keyView = toArrayBufferView(rawStreamKey);
  try {
    return await globalThis.crypto.subtle.importKey(
      "raw",
      keyView,
      { name: "AES-GCM" },
      false,
      [usage]
    );
  } finally {
    if (keyView !== rawStreamKey) {
      keyView.fill(0);
    }
    rawStreamKey.fill(0);
  }
}

export class AsyncStreamSealer {
  private readonly sealer: WasmSealerLike;
  private cryptoKey: CryptoKey | null;
  private readonly preamble: Uint8Array<ArrayBuffer>;

  private constructor(
    sealer: WasmSealerLike,
    cryptoKey: CryptoKey | null,
    preamble: Uint8Array<ArrayBuffer>
  ) {
    this.sealer = sealer;
    this.cryptoKey = cryptoKey;
    this.preamble = preamble;
  }

  static async createV1(
    keyBytes: Uint8Array,
    totalPlaintextBytes: number,
    opts?: CryptoEngineOptions
  ): Promise<AsyncStreamSealer> {
    const wasm = opts?.wasm ?? DEFAULT_BINDINGS;
    const sealer = new wasm.StreamSealer(keyBytes, totalPlaintextBytes);
    try {
      return await AsyncStreamSealer.finishInit(sealer, keyBytes, wasm, opts);
    } catch (err) {
      sealer.free();
      throw err;
    }
  }

  static async createV2(
    keyBytes: Uint8Array,
    totalPlaintextBytes: number,
    metadataJson: string,
    opts?: CryptoEngineOptions
  ): Promise<AsyncStreamSealer> {
    const wasm = opts?.wasm ?? DEFAULT_BINDINGS;
    const sealer = new wasm.StreamSealerV2(
      keyBytes,
      totalPlaintextBytes,
      metadataJson
    );
    try {
      return await AsyncStreamSealer.finishInit(sealer, keyBytes, wasm, opts);
    } catch (err) {
      sealer.free();
      throw err;
    }
  }

  private static async finishInit(
    sealer: WasmSealerLike,
    keyBytes: Uint8Array,
    wasm: WasmCryptoBindings,
    opts?: CryptoEngineOptions
  ): Promise<AsyncStreamSealer> {
    const preamble = toArrayBufferView(sealer.preamble());
    let cryptoKey: CryptoKey | null = null;
    if (!opts?.forceWasm && isWebCryptoAesGcmAvailable()) {
      const streamKey = wasm.deriveStreamKey(keyBytes, preamble);
      try {
        cryptoKey = await importNonExtractableAesGcmKey(streamKey, "encrypt");
      } catch {
        cryptoKey = null;
      }
    }
    return new AsyncStreamSealer(sealer, cryptoKey, preamble);
  }

  usingWebCrypto(): boolean {
    return this.cryptoKey !== null;
  }

  totalWireBytes(): number {
    return this.sealer.totalWireBytes();
  }

  totalChunks(): number {
    return this.sealer.totalChunks();
  }

  nextPlaintextNeeded(): number {
    return this.sealer.nextPlaintextNeeded();
  }

  isDone(): boolean {
    return this.sealer.isDone();
  }

  nextIsFinal(): boolean {
    return this.sealer.nextIsFinal();
  }

  async sealNextChunk(plaintextSlice: Uint8Array): Promise<Uint8Array> {
    const chunks = await this.sealBatch([plaintextSlice]);
    return chunks[0];
  }

  /**
   * Reads up to `maxCount` chunks using `readSlice(need)` (matching each
   * chunk's exact `nextPlaintextNeeded()`), prepares framing sequentially in
   * WASM, and encrypts the batch concurrently via WebCrypto (or sequentially
   * in WASM fallback mode).
   */
  async sealBatchFromReader(
    maxCount: number,
    readSlice: (need: number) => Promise<Uint8Array>
  ): Promise<{ chunks: Uint8Array[]; isFinal: boolean }> {
    const key = this.cryptoKey;
    if (!key) {
      const chunks: Uint8Array[] = [];
      let isFinal = false;
      while (!this.sealer.isDone() && chunks.length < maxCount) {
        const need = this.sealer.nextPlaintextNeeded();
        isFinal = this.sealer.nextIsFinal();
        const slice = need > 0 ? await readSlice(need) : new Uint8Array(0);
        try {
          chunks.push(this.sealer.sealNextChunk(slice));
        } finally {
          slice.fill(0);
        }
      }
      return { chunks, isFinal };
    }

    const preparedItems: Array<{
      nonce: Uint8Array<ArrayBuffer>;
      framedPlaintext: Uint8Array<ArrayBuffer>;
      includePreamble: boolean;
    }> = [];
    let isFinal = false;

    try {
      while (!this.sealer.isDone() && preparedItems.length < maxCount) {
        const need = this.sealer.nextPlaintextNeeded();
        isFinal = this.sealer.nextIsFinal();
        const slice = need > 0 ? await readSlice(need) : new Uint8Array(0);
        let prepared: WasmPreparedChunkLike | null = null;
        try {
          prepared = this.sealer.prepareNextChunk(slice);
          preparedItems.push({
            nonce: toArrayBufferView(prepared.nonce()),
            framedPlaintext: toArrayBufferView(prepared.framedPlaintext()),
            includePreamble: prepared.includePreamble(),
          });
        } finally {
          slice.fill(0);
          if (prepared) {
            prepared.free();
          }
        }
      }

      const aad = this.preamble;
      const chunks = await Promise.all(
        preparedItems.map(async (item) => {
          try {
            const ctBuf = await globalThis.crypto.subtle.encrypt(
              {
                name: "AES-GCM",
                iv: item.nonce,
                additionalData: aad,
                tagLength: 128,
              },
              key,
              item.framedPlaintext
            );
            const ct = new Uint8Array(ctBuf);
            if (item.includePreamble) {
              const combined = new Uint8Array(aad.byteLength + ct.byteLength);
              combined.set(aad, 0);
              combined.set(ct, aad.byteLength);
              return combined;
            }
            return ct;
          } finally {
            item.framedPlaintext.fill(0);
          }
        })
      );
      return { chunks, isFinal };
    } finally {
      for (const item of preparedItems) {
        item.framedPlaintext.fill(0);
      }
    }
  }

  async sealBatch(plaintextSlices: readonly Uint8Array[]): Promise<Uint8Array[]> {
    if (plaintextSlices.length === 0) {
      return [];
    }
    const key = this.cryptoKey;
    if (!key) {
      const out: Uint8Array[] = [];
      for (const slice of plaintextSlices) {
        out.push(this.sealer.sealNextChunk(slice));
      }
      return out;
    }

    const preparedItems: Array<{
      nonce: Uint8Array<ArrayBuffer>;
      framedPlaintext: Uint8Array<ArrayBuffer>;
      includePreamble: boolean;
    }> = [];

    try {
      for (const slice of plaintextSlices) {
        const prepared = this.sealer.prepareNextChunk(slice);
        try {
          preparedItems.push({
            nonce: toArrayBufferView(prepared.nonce()),
            framedPlaintext: toArrayBufferView(prepared.framedPlaintext()),
            includePreamble: prepared.includePreamble(),
          });
        } finally {
          prepared.free();
        }
      }

      const aad = this.preamble;
      const encrypted = await Promise.all(
        preparedItems.map(async (item) => {
          try {
            const ctBuf = await globalThis.crypto.subtle.encrypt(
              {
                name: "AES-GCM",
                iv: item.nonce,
                additionalData: aad,
                tagLength: 128,
              },
              key,
              item.framedPlaintext
            );
            const ct = new Uint8Array(ctBuf);
            if (item.includePreamble) {
              const combined = new Uint8Array(aad.byteLength + ct.byteLength);
              combined.set(aad, 0);
              combined.set(ct, aad.byteLength);
              return combined;
            }
            return ct;
          } finally {
            item.framedPlaintext.fill(0);
          }
        })
      );
      return encrypted;
    } finally {
      for (const item of preparedItems) {
        item.framedPlaintext.fill(0);
      }
    }
  }

  free(): void {
    this.cryptoKey = null;
    this.preamble.fill(0);
    this.sealer.free();
  }
}

export class AsyncStreamOpener {
  private readonly opener: WasmOpenerLike;
  private cryptoKey: CryptoKey | null;
  private readonly preamble: Uint8Array<ArrayBuffer>;

  private constructor(
    opener: WasmOpenerLike,
    cryptoKey: CryptoKey | null,
    preamble: Uint8Array<ArrayBuffer>
  ) {
    this.opener = opener;
    this.cryptoKey = cryptoKey;
    this.preamble = preamble;
  }

  static async create(
    keyBytes: Uint8Array,
    preambleBytes: Uint8Array,
    opts?: CryptoEngineOptions
  ): Promise<AsyncStreamOpener> {
    const wasm = opts?.wasm ?? DEFAULT_BINDINGS;
    const opener = new wasm.StreamOpener(keyBytes, preambleBytes);
    try {
      const preamble = toArrayBufferView(opener.preamble());
      let cryptoKey: CryptoKey | null = null;
      if (!opts?.forceWasm && isWebCryptoAesGcmAvailable()) {
        const streamKey = wasm.deriveStreamKey(keyBytes, preamble);
        try {
          cryptoKey = await importNonExtractableAesGcmKey(streamKey, "decrypt");
        } catch {
          cryptoKey = null;
        }
      }
      return new AsyncStreamOpener(opener, cryptoKey, preamble);
    } catch (err) {
      opener.free();
      throw err;
    }
  }

  usingWebCrypto(): boolean {
    return this.cryptoKey !== null;
  }

  isDone(): boolean {
    return this.opener.isDone();
  }

  wireVersion(): number {
    return this.opener.wireVersion();
  }

  metadataJson(): string | undefined {
    return this.opener.metadataJson();
  }

  declaredLen(): number | undefined {
    return this.opener.declaredLen();
  }

  poison(): void {
    this.opener.poison();
  }

  async openChunk(
    index: number,
    frame: Uint8Array,
    isFinal: boolean
  ): Promise<Uint8Array> {
    const parts = await this.openBatch(index, [frame], [isFinal]);
    return parts[0];
  }

  async openBatch(
    startIndex: number,
    frames: readonly Uint8Array[],
    finalFlags: readonly boolean[]
  ): Promise<Uint8Array[]> {
    if (frames.length === 0 || frames.length !== finalFlags.length) {
      this.opener.poison();
      throw new Error(CHUNK_AUTH_ERROR);
    }

    const key = this.cryptoKey;
    if (!key) {
      const out: Uint8Array[] = [];
      try {
        for (let k = 0; k < frames.length; k++) {
          out.push(
            this.opener.openChunk(startIndex + k, frames[k], finalFlags[k])
          );
        }
        return out;
      } catch (err) {
        for (const p of out) {
          p.fill(0);
        }
        throw err;
      }
    }

    const frameLens = new Uint32Array(frames.length);
    const flagsU8 = new Uint8Array(frames.length);
    for (let k = 0; k < frames.length; k++) {
      frameLens[k] = frames[k].byteLength;
      flagsU8[k] = finalFlags[k] ? 1 : 0;
    }

    let flatNonces: Uint8Array;
    try {
      flatNonces = this.opener.prepareOpenBatch(startIndex, frameLens, flagsU8);
    } catch {
      this.opener.poison();
      throw new Error(CHUNK_AUTH_ERROR);
    }

    const aad = this.preamble;
    const settled = await Promise.allSettled(
      frames.map((frame, k) => {
        const nonce = toArrayBufferView(
          flatNonces.subarray(k * NONCE_LEN, (k + 1) * NONCE_LEN)
        );
        return globalThis.crypto.subtle.decrypt(
          {
            name: "AES-GCM",
            iv: nonce,
            additionalData: aad,
            tagLength: 128,
          },
          key,
          toArrayBufferView(frame)
        );
      })
    );

    const anyRejected = settled.some((r) => r.status === "rejected");
    if (anyRejected) {
      for (const r of settled) {
        if (r.status === "fulfilled") {
          new Uint8Array(r.value).fill(0);
        }
      }
      this.opener.poison();
      throw new Error(CHUNK_AUTH_ERROR);
    }

    const decryptedViews = settled.map(
      (r) => new Uint8Array((r as PromiseFulfilledResult<ArrayBuffer>).value)
    );
    const out: Uint8Array[] = [];
    try {
      for (let k = 0; k < decryptedViews.length; k++) {
        out.push(
          this.opener.finishOpenChunk(
            startIndex + k,
            decryptedViews[k],
            finalFlags[k]
          )
        );
      }
      return out;
    } catch (err) {
      for (const p of out) {
        p.fill(0);
      }
      throw err;
    } finally {
      for (const v of decryptedViews) {
        v.fill(0);
      }
    }
  }

  free(): void {
    this.cryptoKey = null;
    this.preamble.fill(0);
    this.opener.free();
  }
}
