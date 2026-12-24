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
  buildApiUrl,
  buildShareUrl,
  defaultFilename,
  parseReceiveLocation,
  type ReceiveParseResult,
  sanitizeFilename,
  shouldStripReceiveFragment,
  zeroize,
} from "./url";

export { buildApiUrl, sanitizeFilename };

const HEADER_LEN = 40;
const THROUGHPUT_INTERVAL_MS = 500;
const COPY_FEEDBACK_MS = 2000;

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

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

async function computeSha256Hex(blob: Blob): Promise<string> {
  const buf = await blob.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return bytesToHex(new Uint8Array(digest));
}

function setProgress(
  fillEl: HTMLElement,
  labelEl: HTMLElement,
  percent: number,
  label: string
): void {
  const clamped = Math.max(0, Math.min(100, Math.round(percent)));
  fillEl.style.width = `${clamped}%`;
  labelEl.textContent = label;
}

function createThroughputTracker(): {
  format: (doneBytes: number, totalBytes: number, force?: boolean) => string;
} {
  const startMs = performance.now();
  let lastUpdateMs = 0;
  let lastRateText = "0.0 MB/s";

  return {
    format(doneBytes: number, totalBytes: number, force = false): string {
      const now = performance.now();
      if (force || lastUpdateMs === 0 || now - lastUpdateMs >= THROUGHPUT_INTERVAL_MS) {
        const elapsedSec = Math.max((now - startMs) / 1000, 0.001);
        const mbps = doneBytes / (1024 * 1024) / elapsedSec;
        lastRateText = `${mbps.toFixed(1)} MB/s`;
        lastUpdateMs = now;
      }
      const pct =
        totalBytes > 0
          ? Math.min(100, Math.round((doneBytes / totalBytes) * 100))
          : 100;
      return `${formatBytes(doneBytes)} / ${formatBytes(totalBytes)} · ${pct}% · ${lastRateText}`;
    },
  };
}

async function copyWithFeedback(
  text: string,
  btn: HTMLButtonElement,
  fallbackInput?: HTMLInputElement
): Promise<void> {
  const originalLabel = "Copy";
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
    btn.textContent = "Copied ✓";
    setTimeout(() => {
      btn.textContent = originalLabel;
    }, COPY_FEEDBACK_MS);
  }
}

export function parseFragment(
  pathname: string,
  hash: string
): ReceiveParseResult {
  return parseReceiveLocation(pathname, hash);
}

export function showError(title: string, detail: string): void {
  const resultSuccess = byId<HTMLElement>("result-success");
  const resultError = byId<HTMLElement>("result-error");
  const errorTitle = byId<HTMLElement>("result-error-title");
  const errorDetail = byId<HTMLElement>("result-error-detail");

  hide(resultSuccess);
  errorTitle.textContent = title;
  errorDetail.textContent = detail;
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

function setActiveTab(mode: "send" | "receive"): void {
  const tabSend = byId<HTMLButtonElement>("tab-send");
  const tabReceive = byId<HTMLButtonElement>("tab-receive");
  const isSend = mode === "send";

  tabSend.classList.toggle("tab--active", isSend);
  tabSend.setAttribute("aria-pressed", String(isSend));
  tabReceive.classList.toggle("tab--active", !isSend);
  tabReceive.setAttribute("aria-pressed", String(!isSend));
}

export async function sendFile(
  client: RelayClient,
  file: File,
  signal: AbortSignal,
  onActiveDropId: (dropId: string | null) => void
): Promise<{ shareUrl: string; qrSvg: string }> {
  const progressFill = byId<HTMLElement>("upload-progress-fill");
  const progressLabel = byId<HTMLElement>("upload-progress-label");

  setProgress(progressFill, progressLabel, 0, "Initializing encryption...");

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
        progressLabel.textContent = msg;
      },
      signal
    );
    onActiveDropId(dropId);

    const shareUrl = buildShareUrl(location.origin, dropId, keyBytes, file.name);
    // Zeroize JS key buffer immediately after WASM init & share URL construction.
    zeroize(keyBytes);
    keyBytes = null;

    const tracker = createThroughputTracker();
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

      await client.putChunk(
        dropId,
        chunkIndex,
        wireChunk,
        isFinal,
        (msg) => {
          progressLabel.textContent = msg;
        },
        signal
      );

      ackedWireBytes += wireChunk.length;
      const pct =
        totalWireBytes > 0
          ? Math.min(100, Math.round((ackedWireBytes / totalWireBytes) * 100))
          : 100;
      setProgress(
        progressFill,
        progressLabel,
        pct,
        tracker.format(ackedWireBytes, totalWireBytes, isFinal)
      );
      chunkIndex++;
    }

    onActiveDropId(null);
    const qr = QrCode.encodeText(shareUrl);
    const qrSvg = qr.toSvgString(4);
    return { shareUrl, qrSvg };
  } finally {
    if (keyBytes) {
      zeroize(keyBytes);
    }
    if (sealer) {
      sealer.free();
    }
  }
}

export async function receiveFile(
  client: RelayClient,
  dropId: string,
  initialKey: Uint8Array,
  chosenFilenameRaw: string
): Promise<void> {
  const receiveWarning = byId<HTMLElement>("receive-warning");
  const progressWrap = byId<HTMLElement>("download-progress");
  const progressFill = byId<HTMLElement>("download-progress-fill");
  const progressLabel = byId<HTMLElement>("download-progress-label");

  show(progressWrap);
  setProgress(progressFill, progressLabel, 0, "Claiming drop...");

  let keyBytes: Uint8Array | null = initialKey;
  let opener: StreamOpener | null = null;

  try {
    await ensureWasm();

    const claimed = await client.claimDrop(dropId, (msg) => {
      progressLabel.textContent = msg;
    });
    show(receiveWarning);

    const deadlineMs = Date.parse(claimed.expires_at);
    const chunkCount = claimed.chunk_count;
    const totalCipherBytes = claimed.total_ciphertext_bytes;
    if (chunkCount < 1) {
      throw new Error("Decryption failed: invalid key or corrupted file.");
    }

    const tracker = createThroughputTracker();
    const plaintextParts: BlobPart[] = [];
    let receivedCipherBytes = 0;

    for (let i = 0; i < chunkCount; i++) {
      const rawChunk = await client.getChunk(dropId, i, deadlineMs, (msg) => {
        progressLabel.textContent = msg;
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

      const pct =
        totalCipherBytes > 0
          ? Math.min(100, Math.round((receivedCipherBytes / totalCipherBytes) * 100))
          : 100;
      setProgress(
        progressFill,
        progressLabel,
        pct,
        tracker.format(receivedCipherBytes, totalCipherBytes, isFinal)
      );
    }

    if (!opener || !opener.isDone()) {
      throw new Error("Decryption failed: invalid key or corrupted file.");
    }

    // Only trigger Blob download after final chunk AEAD + length-prefix check succeed.
    const blob = new Blob(plaintextParts, { type: "application/octet-stream" });
    const sha256Hex = await computeSha256Hex(blob);
    const objectUrl = URL.createObjectURL(blob);
    const chosenName =
      sanitizeFilename(chosenFilenameRaw) ?? defaultFilename(dropId);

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
    if (deleteStatus === 200 || deleteStatus === 404) {
      showSuccess("File saved. This link is now dead.", sha256Hex);
    } else {
      showSuccess(
        `File saved. Could not confirm immediate deletion; this link expires at ${claimed.expires_at}.`,
        sha256Hex
      );
    }
  } catch (err) {
    hide(receiveWarning);
    if (err instanceof RelayHttpError) {
      const msg = mapErrorToUxMessage(err, "receive");
      const detail =
        msg === "Link expired."
          ? "This drop has already been claimed, deleted, or expired."
          : "Verify your connection and try again if the drop has not expired.";
      showError(msg, detail);
    } else {
      showError(
        "Decryption failed",
        "Invalid key or corrupted file."
      );
    }
  } finally {
    if (keyBytes) {
      zeroize(keyBytes);
      keyBytes = null;
    }
    if (opener) {
      opener.free();
    }
  }
}

function initSendView(client: RelayClient): void {
  const sendView = byId<HTMLElement>("send-view");
  const receiveInfoView = byId<HTMLElement>("receive-info-view");
  const tabSend = byId<HTMLButtonElement>("tab-send");
  const tabReceive = byId<HTMLButtonElement>("tab-receive");
  const backToSendBtn = byId<HTMLButtonElement>("back-to-send-btn");

  const dropZone = byId<HTMLElement>("drop-zone");
  const fileInput = byId<HTMLInputElement>("file-input");
  const fileChip = byId<HTMLElement>("file-chip");
  const fileChipName = byId<HTMLElement>("file-chip-name");
  const fileChipSize = byId<HTMLElement>("file-chip-size");
  const fileRemoveBtn = byId<HTMLButtonElement>("file-remove-btn");

  const sendBtn = byId<HTMLButtonElement>("send-btn");
  const cancelBtn = byId<HTMLButtonElement>("cancel-btn");
  const sendWarning = byId<HTMLElement>("send-warning");
  const progressWrap = byId<HTMLElement>("upload-progress");
  const progressLabel = byId<HTMLElement>("upload-progress-label");
  const uploadResult = byId<HTMLElement>("upload-result");
  const shareUrlInput = byId<HTMLInputElement>("share-url");
  const copyUrlBtn = byId<HTMLButtonElement>("copy-url-btn");
  const qrContainer = byId<HTMLElement>("qr-container");
  const downloadQrBtn = byId<HTMLButtonElement>("download-qr-btn");
  const sendAnotherBtn = byId<HTMLButtonElement>("send-another-btn");
  const sendError = byId<HTMLElement>("send-error");
  const sendErrorTitle = byId<HTMLElement>("send-error-title");
  const sendErrorDetail = byId<HTMLElement>("send-error-detail");

  setActiveTab("send");
  show(sendView);

  tabSend.addEventListener("click", () => {
    setActiveTab("send");
    hide(receiveInfoView);
    show(sendView);
  });

  tabReceive.addEventListener("click", () => {
    setActiveTab("receive");
    hide(sendView);
    show(receiveInfoView);
  });

  backToSendBtn.addEventListener("click", () => {
    setActiveTab("send");
    hide(receiveInfoView);
    show(sendView);
  });

  let selectedFile: File | null = null;
  let abortController: AbortController | null = null;
  let activeDropId: string | null = null;
  let lastQrSvg: string | null = null;

  const setSelectedFile = (file: File | null) => {
    selectedFile = file;
    hide(sendError);
    if (file) {
      fileChipName.textContent = file.name;
      fileChipSize.textContent = formatBytes(file.size);
      show(fileChip);
      sendBtn.disabled = false;
    } else {
      fileInput.value = "";
      fileChipName.textContent = "";
      fileChipSize.textContent = "";
      hide(fileChip);
      sendBtn.disabled = true;
    }
  };

  dropZone.addEventListener("click", () => {
    if (!fileInput.disabled) {
      fileInput.click();
    }
  });

  dropZone.addEventListener("keydown", (ev: KeyboardEvent) => {
    if ((ev.key === "Enter" || ev.key === " ") && !fileInput.disabled) {
      ev.preventDefault();
      fileInput.click();
    }
  });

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
    dropZone.classList.remove("drop-zone--dragover");
    if (fileInput.disabled) return;
    const dropped = ev.dataTransfer?.files?.[0] ?? null;
    if (dropped) {
      setSelectedFile(dropped);
    }
  });

  fileInput.addEventListener("change", () => {
    const picked = fileInput.files?.[0] ?? null;
    setSelectedFile(picked);
  });

  fileRemoveBtn.addEventListener("click", () => {
    setSelectedFile(null);
  });

  copyUrlBtn.addEventListener("click", () => {
    void copyWithFeedback(shareUrlInput.value, copyUrlBtn, shareUrlInput);
  });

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

  sendAnotherBtn.addEventListener("click", () => {
    shareUrlInput.value = "";
    qrContainer.textContent = "";
    lastQrSvg = null;
    setSelectedFile(null);
    hide(uploadResult);
    hide(progressWrap);
    hide(sendError);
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
    const file = selectedFile;
    if (!file) return;

    hide(sendError);
    hide(uploadResult);
    show(progressWrap);
    show(sendWarning);
    show(cancelBtn);
    sendBtn.disabled = true;
    fileInput.disabled = true;
    fileRemoveBtn.disabled = true;
    dropZone.classList.add("drop-zone--disabled");
    dropZone.setAttribute("aria-disabled", "true");

    abortController = new AbortController();
    activeDropId = null;

    try {
      const { shareUrl, qrSvg } = await sendFile(
        client,
        file,
        abortController.signal,
        (dropId) => {
          activeDropId = dropId;
        }
      );

      shareUrlInput.value = shareUrl;
      lastQrSvg = qrSvg;

      const parser = new DOMParser();
      const svgDoc = parser.parseFromString(qrSvg, "image/svg+xml");
      qrContainer.textContent = "";
      qrContainer.appendChild(document.importNode(svgDoc.documentElement, true));

      show(uploadResult);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        progressLabel.textContent = "Upload cancelled.";
      } else {
        sendErrorTitle.textContent = mapErrorToUxMessage(err, "send");
        sendErrorDetail.textContent = "Please try again.";
        show(sendError);
      }
    } finally {
      abortController = null;
      hide(cancelBtn);
      hide(sendWarning);
      fileInput.disabled = false;
      fileRemoveBtn.disabled = false;
      dropZone.classList.remove("drop-zone--disabled");
      dropZone.removeAttribute("aria-disabled");
      sendBtn.disabled = !selectedFile;
    }
  });
}

function initReceiveView(client: RelayClient): void {
  const receiveView = byId<HTMLElement>("receive-view");
  const tabSend = byId<HTMLButtonElement>("tab-send");
  const controlsEl = byId<HTMLElement>("receive-controls");
  const saveAsInput = byId<HTMLInputElement>("save-as");
  const claimBtn = byId<HTMLButtonElement>("claim-btn");
  const copyHashBtn = byId<HTMLButtonElement>("copy-hash-btn");
  const hashEl = byId<HTMLElement>("result-hash");

  setActiveTab("receive");
  show(receiveView);

  tabSend.addEventListener("click", () => {
    location.assign("/");
  });

  // Parse and validate fragment immediately on load, then strip it from
  // the address bar BEFORE any network call.
  const parsed = parseFragment(location.pathname, location.hash);
  if (location.hash) {
    history.replaceState(null, "", location.pathname);
  }

  if (!parsed.ok) {
    hide(controlsEl);
    showError(
      parsed.error,
      "Check that you opened the complete share link including the #key fragment."
    );
    return;
  }

  const dropId = parsed.dropId;
  let keyBytes: Uint8Array | null = parsed.key;
  saveAsInput.value = parsed.filename ?? defaultFilename(dropId);

  copyHashBtn.addEventListener("click", () => {
    void copyWithFeedback(hashEl.textContent ?? "", copyHashBtn);
  });

  claimBtn.addEventListener("click", async () => {
    const activeKey = keyBytes;
    if (!activeKey) {
      showError(
        "Missing decryption key in link fragment.",
        "Reload the original share link to retry."
      );
      return;
    }
    keyBytes = null;

    claimBtn.disabled = true;
    saveAsInput.disabled = true;

    await receiveFile(client, dropId, activeKey, saveAsInput.value);
  });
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

export function bootstrap(): void {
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
  if (location.pathname.startsWith("/d/")) {
    initReceiveView(client);
  } else {
    initSendView(client);
  }
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  bootstrap();
}
