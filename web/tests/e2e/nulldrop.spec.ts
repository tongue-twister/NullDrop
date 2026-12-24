import { expect, test } from "@playwright/test";
import { spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const webDir = resolve(__dirname, "..", "..");
const distDir = resolve(webDir, "dist");

function findFreePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close(() => reject(new Error("failed to bind free port")));
        return;
      }
      const port = addr.port;
      srv.close(() => resolvePort(port));
    });
  });
}

function resolveRelayBinary(): string {
  const candidates = [
    process.env.NULLDROP_RELAY_BIN,
    resolve(webDir, "..", "target", "release", "relay"),
    resolve(webDir, "..", "target", "debug", "relay"),
    "/usr/local/bin/relay",
  ].filter((p): p is string => Boolean(p));

  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  throw new Error(
    `Relay binary not found. Set NULLDROP_RELAY_BIN or build nulldrop-relay first. Checked: ${candidates.join(", ")}`
  );
}

async function waitForRelay(baseUrl: string, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(`${baseUrl}/`);
      if (resp.status === 200) return;
    } catch {
      // Not listening yet
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Relay did not become ready at ${baseUrl} within ${timeoutMs}ms`);
}

function base64UrlToVariants(b64url: string): string[] {
  const pad = "=".repeat((4 - (b64url.length % 4)) % 4);
  const stdB64 = b64url.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const raw = Buffer.from(stdB64, "base64");
  return [b64url, raw.toString("hex"), stdB64, stdB64.replace(/=+$/, "")];
}

let relayProc: ChildProcess | null = null;
let dataDir: string;
let workDir: string;
let baseUrl: string;

test.beforeAll(async () => {
  dataDir = mkdtempSync(join(tmpdir(), "nulldrop-e2e-data-"));
  workDir = mkdtempSync(join(tmpdir(), "nulldrop-e2e-work-"));
  const port = await findFreePort();
  baseUrl = `http://127.0.0.1:${port}`;

  const bin = resolveRelayBinary();
  relayProc = spawn(bin, ["serve"], {
    env: {
      ...process.env,
      NULLDROP_BIND: `127.0.0.1:${port}`,
      NULLDROP_DATA_DIR: dataDir,
      NULLDROP_WEB_DIR: distDir,
      NULLDROP_POW_DIFFICULTY: "8",
      NULLDROP_GRACE_SECS: "2",
      NULLDROP_SWEEP_INTERVAL_SECS: "1",
      NULLDROP_POW_ADAPTIVE_THRESHOLD: "10000",
    },
    stdio: "pipe",
  });

  await waitForRelay(baseUrl);
});

test.afterAll(async () => {
  if (relayProc && !relayProc.killed) {
    relayProc.kill("SIGTERM");
    await new Promise((r) => setTimeout(r, 300));
  }
  if (dataDir) rmSync(dataDir, { recursive: true, force: true });
  if (workDir) rmSync(workDir, { recursive: true, force: true });
});

test("10 MB round-trip SHA-256 match, zero key leakage, headers, storage, and expired states", async ({
  browser,
}) => {
  const TEN_MB = 10 * 1024 * 1024;
  const payload = Buffer.alloc(TEN_MB);
  for (let i = 0; i < TEN_MB; i++) {
    payload[i] = (i * 131 + 17) & 0xff;
  }
  const expectedSha256 = createHash("sha256").update(payload).digest("hex");
  const inputPath = join(workDir, "sample-10mb.bin");
  writeFileSync(inputPath, payload);

  const recordedRequests: Array<{
    url: string;
    headers: string;
    postData: string;
  }> = [];

  const attachSpy = (p: import("@playwright/test").Page) => {
    const record = (req: import("@playwright/test").Request) => {
      const headersStr = JSON.stringify(req.headers());
      const bodyBuf = req.postDataBuffer();
      const bodyStr = bodyBuf ? bodyBuf.toString("latin1") : "";
      recordedRequests.push({
        url: req.url(),
        headers: headersStr,
        postData: bodyStr,
      });
    };
    p.on("request", record);
    p.on("requestfailed", record);
  };

  // --- 1. Sender flow: upload 10 MB ---
  const senderCtx = await browser.newContext();
  const senderPage = await senderCtx.newPage();
  attachSpy(senderPage);

  const rootResp = await senderPage.goto(`${baseUrl}/`);
  expect(rootResp?.status()).toBe(200);
  expect(rootResp?.headers()["referrer-policy"]).toBe("no-referrer");
  expect(rootResp?.headers()["content-security-policy"]).toContain(
    "script-src 'self' 'wasm-unsafe-eval'"
  );

  await senderPage.setInputFiles("#file-input", inputPath);
  await senderPage.click("#send-btn");
  await expect(senderPage.locator("#send-result")).toBeVisible({
    timeout: 45_000,
  });

  const shareUrl = await senderPage.locator("#share-url").inputValue();
  expect(shareUrl).toMatch(
    /^http:\/\/127\.0\.0\.1:\d+\/d\/[A-Za-z0-9_-]{22}#[A-Za-z0-9_-]{43}(&n=[A-Za-z0-9_-]+)?$/
  );
  await expect(senderPage.locator("#qr-container svg")).toBeVisible();

  const fragmentKey = shareUrl.split("#")[1].split("&")[0];
  const keyVariants = base64UrlToVariants(fragmentKey);
  await senderCtx.close();

  // --- 2. Receiver flow: load, verify fragment stripped & headers, claim, decrypt ---
  const recvCtx = await browser.newContext({ acceptDownloads: true });
  const recvPage = await recvCtx.newPage();
  attachSpy(recvPage);

  const recvResp = await recvPage.goto(shareUrl);
  expect(recvResp?.status()).toBe(200);
  expect(recvResp?.headers()["referrer-policy"]).toBe("no-referrer");
  expect(recvResp?.headers()["content-security-policy"]).toContain(
    "default-src 'none'"
  );

  // Immediately after load: fragment stripped, zero browser storage, no key in DOM, no claim yet
  const postLoadState = await recvPage.evaluate(() => ({
    hash: window.location.hash,
    localStorageLen: window.localStorage.length,
    sessionStorageLen: window.sessionStorage.length,
    cookie: document.cookie,
    bodyText: document.body.innerText,
  }));
  expect(postLoadState.hash).toBe("");
  expect(postLoadState.localStorageLen).toBe(0);
  expect(postLoadState.sessionStorageLen).toBe(0);
  expect(postLoadState.cookie).toBe("");
  expect(postLoadState.bodyText).not.toContain(fragmentKey);
  expect(postLoadState.bodyText).toContain("global passive observer");

  // Explicit click triggers claim + decrypt + download + DELETE
  const downloadPromise = recvPage.waitForEvent("download", {
    timeout: 45_000,
  });
  await recvPage.click("#claim-btn");
  const download = await downloadPromise;
  const savedPath = join(workDir, "downloaded-10mb.bin");
  await download.saveAs(savedPath);

  await expect(recvPage.locator("#receive-done")).toContainText(
    "This link is now dead",
    { timeout: 15_000 }
  );

  const actualSha256 = createHash("sha256")
    .update(readFileSync(savedPath))
    .digest("hex");
  expect(actualSha256).toBe(expectedSha256);
  await recvCtx.close();

  // --- 3. Assert zero key leakage across ALL upload + receive requests ---
  expect(recordedRequests.length).toBeGreaterThan(0);
  for (const req of recordedRequests) {
    for (const variant of keyVariants) {
      expect(req.url).not.toContain(variant);
      expect(req.headers).not.toContain(variant);
      expect(req.postData).not.toContain(variant);
    }
  }

  // --- 4. Second visit after real DELETE -> real 404 -> "Link expired." ---
  const revisitCtx = await browser.newContext();
  const revisitPage = await revisitCtx.newPage();
  await revisitPage.goto(shareUrl);
  await revisitPage.click("#claim-btn");
  await expect(revisitPage.locator("#receive-error")).toContainText(
    "Link expired"
  );
  await revisitCtx.close();

  // --- 5. Route-intercepted 410 DROP_GONE on claim -> "Link expired." (no sleep) ---
  const goneCtx = await browser.newContext();
  const gonePage = await goneCtx.newPage();
  await gonePage.route("**/v1/drops/*/claim", async (route) => {
    await route.fulfill({
      status: 410,
      contentType: "application/json",
      body: JSON.stringify({
        data: null,
        error: { code: "DROP_GONE", message: "drop has already been claimed" },
        meta: {},
      }),
    });
  });
  await gonePage.goto(shareUrl);
  await gonePage.click("#claim-btn");
  await expect(gonePage.locator("#receive-error")).toContainText("Link expired");
  await goneCtx.close();
});

test("preserves original filename (photo.png) and supports legacy URL .bin fallback", async ({
  browser,
}) => {
  const pngPayload = Buffer.from("fake-png-bytes-for-e2e-filename-test");
  const photoPath = join(workDir, "photo.png");
  writeFileSync(photoPath, pngPayload);

  // 1. Upload photo.png -> share URL carries &n=
  const senderCtx = await browser.newContext();
  const senderPage = await senderCtx.newPage();
  await senderPage.goto(`${baseUrl}/`);
  await senderPage.setInputFiles("#file-input", photoPath);
  await senderPage.click("#send-btn");
  await expect(senderPage.locator("#send-result")).toBeVisible({ timeout: 30_000 });
  const shareUrl = await senderPage.locator("#share-url").inputValue();
  expect(shareUrl).toContain("&n=");
  await senderCtx.close();

  // 2. Receiver sees pre-filled "photo.png" and downloads with suggestedFilename() === "photo.png"
  const recvCtx = await browser.newContext({ acceptDownloads: true });
  const recvPage = await recvCtx.newPage();
  await recvPage.goto(shareUrl);
  await expect(recvPage.locator("#filename-input")).toHaveValue("photo.png");

  const dlPromise = recvPage.waitForEvent("download", { timeout: 30_000 });
  await recvPage.click("#claim-btn");
  const dl = await dlPromise;
  expect(dl.suggestedFilename()).toBe("photo.png");
  await recvCtx.close();

  // 3. Upload again, strip &n= to simulate legacy URL -> receiver falls back to nulldrop-<id8>.bin
  const sender2Ctx = await browser.newContext();
  const sender2Page = await sender2Ctx.newPage();
  await sender2Page.goto(`${baseUrl}/`);
  await sender2Page.setInputFiles("#file-input", photoPath);
  await sender2Page.click("#send-btn");
  await expect(sender2Page.locator("#send-result")).toBeVisible({ timeout: 30_000 });
  const fullUrl = await sender2Page.locator("#share-url").inputValue();
  const legacyUrl = fullUrl.split("&n=")[0];
  await sender2Ctx.close();

  const legacyCtx = await browser.newContext({ acceptDownloads: true });
  const legacyPage = await legacyCtx.newPage();
  await legacyPage.goto(legacyUrl);
  const prefilled = await legacyPage.locator("#filename-input").inputValue();
  expect(prefilled).toMatch(/^nulldrop-[A-Za-z0-9_-]{8}\.bin$/);

  const legacyDlPromise = legacyPage.waitForEvent("download", { timeout: 30_000 });
  await legacyPage.click("#claim-btn");
  const legacyDl = await legacyDlPromise;
  expect(legacyDl.suggestedFilename()).toBe(prefilled);
  await legacyCtx.close();
});
