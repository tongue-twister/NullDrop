// NullDrop web client entrypoint (vanilla TS + WebCrypto + WASM).
// Zero browser storage, zero console logging of secrets/fragments/plaintext,
// zero analytics/CDN, fragment stripped immediately on load before any request.

import initWasm, {
  generateFileKey,
  StreamOpener,
  StreamSealer,
} from "../../crates/crypto/pkg/nulldrop_crypto.js";
import { QrCode } from "../vendor/qrcodegen/qrcodegen";
import { mapErrorToUxMessage, RelayClient, RelayHttpError } from "./api";
import {
  buildShareUrl,
  defaultFilename,
  parseReceiveLocation,
  sanitizeFilename,
  shouldStripReceiveFragment,
  zeroize,
} from "./url";

const HEADER_LEN = 40;

let wasmReadyPromise: Promise<void> | null = null;

function ensureWasm(): Promise<void> {
  if (!wasmReadyPromise) {
    wasmReadyPromise = initWasm({
      module_or_path: "/assets/nulldrop_crypto_bg.wasm",
    }).then(() => undefined);
  }
  return wasmReadyPromise;
}

function hasRequiredCapabilities(): boolean {
  return (
    typeof WebAssembly === "object" &&
    typeof WebAssembly.instantiate === "function" &&
    typeof crypto !== "undefined" &&
    typeof crypto.getRandomValues === "function" &&
    typeof crypto.subtle !== "undefined" &&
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

function solvePowInWorker(
  nonce: string,
  difficulty: number,
  signal?: AbortSignal
): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException("Aborted", "AbortError"));
      return;
    }
    const worker = new Worker("/assets/pow-worker.js", { type: "module" });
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

async function createDropWithPow(
  client: RelayClient,
  onStatus: (msg: string) => void,
  signal: AbortSignal
): Promise<string> {
  for (let powAttempt = 0; powAttempt < 2; powAttempt++) {
    onStatus("Requesting proof-of-work challenge...");
    const challenge = await client.requestPowChallenge(onStatus, signal);
    onStatus(`Solving proof-of-work (difficulty ${challenge.difficulty})...`);
    const counter = await solvePowInWorker(
      challenge.nonce,
      challenge.difficulty,
      signal
    );
    try {
      onStatus("Creating drop...");
      const created = await client.createDrop(
        challenge.nonce,
        counter,
        onStatus,
        signal
      );
      return created.drop_id;
    } catch (err) {
      const isPowErr =
        err instanceof RelayHttpError &&
        (err.code === "POW_EXPIRED" || err.code === "POW_INVALID");
      if (isPowErr && powAttempt === 0) {
        onStatus("Proof-of-work expired, retrying once...");
        continue;
      }
      throw err;
    }
  }
  throw new RelayHttpError(400, "POW_EXPIRED", "Proof-of-work failed");
}

function initSendView(client: RelayClient): void {
  const sendView = byId<HTMLElement>("send-view");
  const fileInput = byId<HTMLInputElement>("file-input");
  const sendBtn = byId<HTMLButtonElement>("send-btn");
  const cancelBtn = byId<HTMLButtonElement>("cancel-btn");
  const sendWarning = byId<HTMLElement>("send-warning");
  const progressWrap = byId<HTMLElement>("send-progress-wrap");
  const progressEl = byId<HTMLProgressElement>("send-progress");
  const statusEl = byId<HTMLElement>("send-status");
  const resultEl = byId<HTMLElement>("send-result");
  const shareUrlInput = byId<HTMLInputElement>("share-url");
  const copyBtn = byId<HTMLButtonElement>("copy-btn");
  const qrContainer = byId<HTMLElement>("qr-container");
  const sendAnotherBtn = byId<HTMLButtonElement>("send-another-btn");
  const errorEl = byId<HTMLElement>("send-error");

  show(sendView);

  let abortController: AbortController | null = null;
  let activeDropId: string | null = null;

  fileInput.addEventListener("change", () => {
    sendBtn.disabled = !fileInput.files || fileInput.files.length === 0;
    hide(errorEl);
  });

  copyBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(shareUrlInput.value);
      copyBtn.textContent = "Copied";
      setTimeout(() => {
        copyBtn.textContent = "Copy";
      }, 1500);
    } catch {
      shareUrlInput.select();
    }
  });

  sendAnotherBtn.addEventListener("click", () => {
    shareUrlInput.value = "";
    qrContainer.textContent = "";
    fileInput.value = "";
    sendBtn.disabled = true;
    hide(resultEl);
    hide(progressWrap);
    hide(errorEl);
  });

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

  sendBtn.addEventListener("click", async () => {
    const file = fileInput.files?.[0];
    if (!file) return;

    hide(errorEl);
    hide(resultEl);
    show(progressWrap);
    show(sendWarning);
    show(cancelBtn);
    sendBtn.disabled = true;
    fileInput.disabled = true;
    progressEl.value = 0;
    statusEl.textContent = "Initializing encryption...";

    abortController = new AbortController();
    activeDropId = null;

    let keyBytes: Uint8Array | null = null;
    let sealer: StreamSealer | null = null;

    try {
      await ensureWasm();
      keyBytes = generateFileKey();
      sealer = new StreamSealer(keyBytes, file.size);
      const totalWireBytes = sealer.totalWireBytes();

      const dropId = await createDropWithPow(
        client,
        (msg) => {
          statusEl.textContent = msg;
        },
        abortController.signal
      );
      activeDropId = dropId;

      const shareUrl = buildShareUrl(location.origin, dropId, keyBytes, file.name);
      // Zeroize JS key buffer immediately after WASM init & share URL construction.
      zeroize(keyBytes);
      keyBytes = null;

      let fileOffset = 0;
      let chunkIndex = 0;
      let ackedWireBytes = 0;

      while (!sealer.isDone()) {
        const need = sealer.nextPlaintextNeeded();
        const isFinal = sealer.nextIsFinal();
        let sliceBytes: Uint8Array;
        if (need > 0) {
          const buf = await file.slice(fileOffset, fileOffset + need).arrayBuffer();
          sliceBytes = new Uint8Array(buf);
          fileOffset += need;
        } else {
          sliceBytes = new Uint8Array(0);
        }

        const wireChunk = sealer.sealNextChunk(sliceBytes);
        zeroize(sliceBytes);

        statusEl.textContent = `Uploading chunk ${chunkIndex + 1} of ${sealer.totalChunks()}...`;
        await client.putChunk(
          dropId,
          chunkIndex,
          wireChunk,
          isFinal,
          (msg) => {
            statusEl.textContent = msg;
          },
          abortController.signal
        );

        ackedWireBytes += wireChunk.length;
        progressEl.value =
          totalWireBytes > 0
            ? Math.min(100, Math.round((ackedWireBytes / totalWireBytes) * 100))
            : 100;
        chunkIndex++;
      }

      activeDropId = null;
      statusEl.textContent = "Upload complete.";
      shareUrlInput.value = shareUrl;

      const qr = QrCode.encodeText(shareUrl);
      const parser = new DOMParser();
      const svgDoc = parser.parseFromString(qr.toSvgString(4), "image/svg+xml");
      qrContainer.textContent = "";
      qrContainer.appendChild(document.importNode(svgDoc.documentElement, true));

      show(resultEl);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        statusEl.textContent = "Upload cancelled.";
      } else {
        errorEl.textContent = mapErrorToUxMessage(err, "send");
        show(errorEl);
      }
    } finally {
      if (keyBytes) {
        zeroize(keyBytes);
      }
      if (sealer) {
        sealer.free();
      }
      abortController = null;
      hide(cancelBtn);
      hide(sendWarning);
      fileInput.disabled = false;
      sendBtn.disabled = !fileInput.files || fileInput.files.length === 0;
    }
  });
}

function initReceiveView(client: RelayClient): void {
  const receiveView = byId<HTMLElement>("receive-view");
  const controlsEl = byId<HTMLElement>("receive-controls");
  const filenameInput = byId<HTMLInputElement>("filename-input");
  const claimBtn = byId<HTMLButtonElement>("claim-btn");
  const receiveWarning = byId<HTMLElement>("receive-warning");
  const progressWrap = byId<HTMLElement>("receive-progress-wrap");
  const progressEl = byId<HTMLProgressElement>("receive-progress");
  const statusEl = byId<HTMLElement>("receive-status");
  const doneEl = byId<HTMLElement>("receive-done");
  const errorEl = byId<HTMLElement>("receive-error");

  show(receiveView);

  // Parse and validate fragment immediately on load, then strip it from
  // the address bar BEFORE any network call.
  const parsed = parseReceiveLocation(location.pathname, location.hash);
  if (location.hash) {
    history.replaceState(null, "", location.pathname);
  }

  if (!parsed.ok) {
    hide(controlsEl);
    errorEl.textContent = parsed.error;
    show(errorEl);
    return;
  }

  const dropId = parsed.dropId;
  let keyBytes: Uint8Array | null = parsed.key;
  filenameInput.value = parsed.filename ?? defaultFilename(dropId);

  claimBtn.addEventListener("click", async () => {
    if (!keyBytes) {
      errorEl.textContent = "Missing decryption key in link fragment.";
      show(errorEl);
      return;
    }

    hide(errorEl);
    hide(doneEl);
    claimBtn.disabled = true;
    filenameInput.disabled = true;
    show(progressWrap);
    progressEl.value = 0;
    statusEl.textContent = "Claiming drop...";

    let opener: StreamOpener | null = null;

    try {
      await ensureWasm();

      const claimed = await client.claimDrop(dropId, (msg) => {
        statusEl.textContent = msg;
      });
      show(receiveWarning);

      const deadlineMs = Date.parse(claimed.expires_at);
      const chunkCount = claimed.chunk_count;
      const totalCipherBytes = claimed.total_ciphertext_bytes;
      if (chunkCount < 1) {
        throw new Error("Decryption failed: invalid key or corrupted file.");
      }

      const plaintextParts: BlobPart[] = [];
      let receivedCipherBytes = 0;

      for (let i = 0; i < chunkCount; i++) {
        statusEl.textContent = `Downloading & decrypting chunk ${i + 1} of ${chunkCount}...`;
        const rawChunk = await client.getChunk(dropId, i, deadlineMs, (msg) => {
          statusEl.textContent = msg;
        });
        receivedCipherBytes += rawChunk.length;

        let frame: Uint8Array;
        if (i === 0) {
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
            opener = new StreamOpener(activeKey, preamble);
          } finally {
            // Zeroize JS key buffer immediately after WASM StreamOpener init.
            zeroize(activeKey);
          }
        } else {
          frame = rawChunk;
        }

        if (!opener) {
          throw new Error("Decryption failed: invalid key or corrupted file.");
        }

        const isFinal = i + 1 === chunkCount;
        const pt = opener.openChunk(i, frame, isFinal);
        if (pt.length > 0) {
          plaintextParts.push(new Uint8Array(pt));
        }

        progressEl.value =
          totalCipherBytes > 0
            ? Math.min(100, Math.round((receivedCipherBytes / totalCipherBytes) * 100))
            : 100;
      }

      if (!opener || !opener.isDone()) {
        throw new Error("Decryption failed: invalid key or corrupted file.");
      }

      // Only trigger Blob download after final chunk AEAD + length-prefix check succeed.
      const blob = new Blob(plaintextParts, { type: "application/octet-stream" });
      const objectUrl = URL.createObjectURL(blob);
      const chosenName =
        sanitizeFilename(filenameInput.value) ?? defaultFilename(dropId);

      const a = document.createElement("a");
      a.href = objectUrl;
      a.download = chosenName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);

      // Delete drop after save
      let deleteStatus = 0;
      try {
        deleteStatus = await client.deleteDrop(dropId);
      } catch {
        deleteStatus = 0;
      }

      hide(receiveWarning);
      statusEl.textContent = "Decryption complete.";
      if (deleteStatus === 200 || deleteStatus === 404) {
        doneEl.textContent = "File saved. This link is now dead.";
      } else {
        doneEl.textContent = `File saved. Could not confirm immediate deletion; this link expires at ${claimed.expires_at}.`;
      }
      show(doneEl);
    } catch (err) {
      hide(receiveWarning);
      if (err instanceof RelayHttpError) {
        errorEl.textContent = mapErrorToUxMessage(err, "receive");
      } else {
        errorEl.textContent = "Decryption failed: invalid key or corrupted file.";
      }
      show(errorEl);
    } finally {
      if (keyBytes) {
        zeroize(keyBytes);
        keyBytes = null;
      }
      if (opener) {
        opener.free();
      }
    }
  });
}

function bootstrap(): void {
  if (!hasRequiredCapabilities()) {
    if (shouldStripReceiveFragment(location.pathname, location.hash)) {
      history.replaceState(null, "", location.pathname);
    }
    show(byId<HTMLElement>("unsupported-view"));
    return;
  }

  const client = new RelayClient(location.origin);
  if (location.pathname.startsWith("/d/")) {
    initReceiveView(client);
  } else {
    initSendView(client);
  }
}

bootstrap();
