import { expect, test } from "@playwright/test";
import { spawn, type ChildProcess } from "node:child_process";
import {
  constants as cryptoConstants,
  createHash,
  generateKeyPairSync,
  verify as cryptoVerify,
} from "node:crypto";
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

const EXPECTED_CSP_META =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'";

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
      NULLDROP_DISABLE_IP_RATE_LIMIT: "true",
      NULLDROP_MAX_DROP_BYTES: String(128 * 1024 * 1024),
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

test("10 MB round-trip SHA-256 match, UI SHA-256 display, copy/QR feedback, zero key leakage, headers, storage, and expired states", async ({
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
  const senderCtx = await browser.newContext({
    acceptDownloads: true,
    permissions: ["clipboard-read", "clipboard-write"],
  });
  const senderPage = await senderCtx.newPage();
  attachSpy(senderPage);

  const rootResp = await senderPage.goto(`${baseUrl}/`);
  expect(rootResp?.status()).toBe(200);
  expect(rootResp?.headers()["referrer-policy"]).toBe("no-referrer");
  expect(rootResp?.headers()["content-security-policy"]).toContain(
    "script-src 'self' 'wasm-unsafe-eval'"
  );

  // Assert exact CSP meta tag (includes font-src 'self') and plain noun heading
  const cspMeta = await senderPage
    .locator('meta[http-equiv="Content-Security-Policy"]')
    .getAttribute("content");
  expect(cspMeta).toBe(EXPECTED_CSP_META);
  await expect(senderPage.locator("h1").first()).toContainText("Send");
  // Clearnet banner MUST stay hidden on loopback relay (127.0.0.1 / localhost)
  await expect(senderPage.locator("#clearnet-banner")).toHaveAttribute(
    "hidden",
    ""
  );
  // Send warning MUST NOT appear before upload completes
  await expect(senderPage.locator("#send-warning")).toHaveAttribute(
    "hidden",
    ""
  );

  // Verify Receive tab info card and return to Send tab
  await senderPage.click("#tab-receive");
  await expect(senderPage.locator("#receive-info-view")).toContainText(
    "Open a NullDrop link"
  );
  await senderPage.click("#tab-send");

  await senderPage.setInputFiles("#file-input", inputPath);
  await expect(senderPage.locator("#file-chip")).toBeVisible();
  await expect(senderPage.locator("#file-chip-name")).toHaveText(
    "sample-10mb.bin"
  );

  await senderPage.click("#send-btn");
  await expect(senderPage.locator("#upload-result")).toBeVisible({
    timeout: 45_000,
  });

  const shareUrl = await senderPage.locator("#share-url").inputValue();
  expect(shareUrl).toMatch(
    /^http:\/\/127\.0\.0\.1:\d+\/d\/[A-Za-z0-9_-]{22}#[A-Za-z0-9_-]{43}(&n=[A-Za-z0-9_-]+)?$/
  );
  await expect(senderPage.locator("#qr-container svg")).toBeVisible();
  await expect(senderPage.locator("#download-qr-btn")).toBeVisible();

  // Copy button feedback
  await senderPage.click("#copy-url-btn");
  await expect(senderPage.locator("#copy-url-btn")).toHaveText("Copied");

  // v1.6.0 send-warning box: visible after upload with TTL + loopback options + copy feedback
  await expect(senderPage.locator("#send-warning")).toBeVisible();
  await expect(senderPage.locator("#send-warning-expiry")).toContainText(
    /in \d+h \d+m/
  );
  await expect(senderPage.locator("#send-warning-options")).toBeVisible();
  await senderPage.click("#copy-bg-cmd");
  await expect(senderPage.locator("#copy-bg-cmd")).toHaveText("Copied");

  // QR SVG download button triggers download
  const qrDlPromise = senderPage.waitForEvent("download");
  await senderPage.click("#download-qr-btn");
  const qrDl = await qrDlPromise;
  expect(qrDl.suggestedFilename()).toBe("nulldrop-qr.svg");

  const fragmentKey = shareUrl.split("#")[1].split("&")[0];
  const keyVariants = base64UrlToVariants(fragmentKey);
  await senderCtx.close();

  // --- 2. Receiver flow: load, verify fragment stripped & headers, claim, decrypt ---
  const recvCtx = await browser.newContext({
    acceptDownloads: true,
    permissions: ["clipboard-read", "clipboard-write"],
  });
  // Headless Chromium rejects showSaveFilePicker with AbortError (no native save dialog);
  // disable FSA in e2e contexts that assert Playwright's <a download> event.
  await recvCtx.addInitScript(() => {
    delete (window as unknown as Record<string, unknown>).showSaveFilePicker;
  });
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

  await expect(recvPage.locator("#result-success")).toContainText(
    "This link is now dead",
    { timeout: 15_000 }
  );

  // SHA-256 shown in UI matches expected plaintext hash
  await expect(recvPage.locator("#result-hash")).toHaveText(expectedSha256);

  // Copy hash button feedback
  await recvPage.click("#copy-hash-btn");
  await expect(recvPage.locator("#copy-hash-btn")).toHaveText("Copied");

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

  // --- 4. Second visit after real DELETE -> real 404 -> expired error ---
  const revisitCtx = await browser.newContext();
  await revisitCtx.addInitScript(() => {
    delete (window as unknown as Record<string, unknown>).showSaveFilePicker;
  });
  const revisitPage = await revisitCtx.newPage();
  await revisitPage.goto(shareUrl);
  await revisitPage.click("#claim-btn");
  await expect(revisitPage.locator("#result-error")).toContainText(
    "This drop is no longer available."
  );
  await revisitCtx.close();

  // --- 5. Route-intercepted 410 DROP_GONE on claim -> expired error (no sleep) ---
  const goneCtx = await browser.newContext();
  await goneCtx.addInitScript(() => {
    delete (window as unknown as Record<string, unknown>).showSaveFilePicker;
  });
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
  await expect(gonePage.locator("#result-error")).toContainText(
    "This drop is no longer available."
  );
  await expect(gonePage.locator("#result-error-code")).toHaveText("410");
  await goneCtx.close();
});

test("preserves original filename (photo.png) and supports legacy URL .bin fallback", async ({
  browser,
}) => {
  const pngPayload = Buffer.from("fake-png-bytes-for-e2e-filename-test");
  const photoPath = join(workDir, "photo.png");
  writeFileSync(photoPath, pngPayload);

  // 1. Upload photo.png (v2) -> share URL MUST omit &n= (filename is in encrypted metadata)
  const senderCtx = await browser.newContext();
  const senderPage = await senderCtx.newPage();
  await senderPage.goto(`${baseUrl}/`);
  await senderPage.setInputFiles("#file-input", photoPath);
  await senderPage.click("#send-btn");
  await expect(senderPage.locator("#upload-result")).toBeVisible({
    timeout: 30_000,
  });
  const shareUrl = await senderPage.locator("#share-url").inputValue();
  expect(shareUrl).not.toContain("&n=");
  await senderCtx.close();

  // 2. Receiver downloads via v2 Blob flow and recovers "photo.png" from encrypted metadata
  const recvCtx = await browser.newContext({ acceptDownloads: true });
  const recvPage = await recvCtx.newPage();
  await recvPage.goto(shareUrl);

  const dlPromise = recvPage.waitForEvent("download", { timeout: 30_000 });
  await recvPage.click("#claim-btn");
  const dl = await dlPromise;
  expect(dl.suggestedFilename()).toBe("photo.png");
  await recvCtx.close();

  // 3. Upload again with "Omit filename" checked -> receiver falls back to nulldrop-<id8>.bin
  const sender2Ctx = await browser.newContext();
  const sender2Page = await sender2Ctx.newPage();
  await sender2Page.goto(`${baseUrl}/`);
  await sender2Page.setInputFiles("#file-input", photoPath);
  await sender2Page.check("#omit-filename-checkbox");
  await sender2Page.click("#send-btn");
  await expect(sender2Page.locator("#upload-result")).toBeVisible({
    timeout: 30_000,
  });
  const omitUrl = await sender2Page.locator("#share-url").inputValue();
  expect(omitUrl).not.toContain("&n=");
  await sender2Ctx.close();

  const omitCtx = await browser.newContext({ acceptDownloads: true });
  const omitPage = await omitCtx.newPage();
  await omitPage.goto(omitUrl);
  const prefilled = await omitPage.locator("#save-as").inputValue();
  expect(prefilled).toMatch(/^nulldrop-[A-Za-z0-9_-]{8}\.bin$/);

  const omitDlPromise = omitPage.waitForEvent("download", {
    timeout: 30_000,
  });
  await omitPage.click("#claim-btn");
  const omitDl = await omitDlPromise;
  expect(omitDl.suggestedFilename()).toBe(prefilled);
  await omitCtx.close();
});

test("mobile viewports (375x667 and 320x568) render cleanly with no horizontal overflow", async ({
  browser,
}) => {
  for (const vp of [
    { width: 375, height: 667 },
    { width: 320, height: 568 },
  ]) {
    const ctx = await browser.newContext({ viewport: vp });
    const page = await ctx.newPage();
    await page.goto(`${baseUrl}/`);
    await expect(page.locator("#send-view .view-title")).toBeVisible();
    await expect(page.locator("#drop-zone")).toBeVisible();
    await expect(page.locator("#send-btn")).toBeVisible();

    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth
    );
    expect(overflow).toBe(false);
    await ctx.close();
  }
});

test("100 MB batched round-trip uses ~25 batch PUT requests and matches SHA-256", async ({
  browser,
}) => {
  test.setTimeout(120_000);
  const HUNDRED_MB = 100 * 1024 * 1024;
  const payload = Buffer.alloc(HUNDRED_MB);
  for (let i = 0; i < HUNDRED_MB; i += 4096) {
    payload[i] = (i >>> 12) & 0xff;
    payload[i + 1] = 0x5a;
  }
  const expectedSha256 = createHash("sha256").update(payload).digest("hex");
  const inputPath = join(workDir, "batch-100mb.bin");
  writeFileSync(inputPath, payload);

  const senderCtx = await browser.newContext();
  const senderPage = await senderCtx.newPage();
  let batchPutCount = 0;
  let singlePutCount = 0;
  senderPage.on("request", (req) => {
    if (req.method() === "PUT") {
      const url = req.url();
      if (url.includes("/chunks?start=")) {
        batchPutCount++;
      } else if (/\/chunks\/\d+/.test(url)) {
        singlePutCount++;
      }
    }
  });

  await senderPage.goto(`${baseUrl}/`);
  await senderPage.setInputFiles("#file-input", inputPath);
  await senderPage.click("#send-btn");
  await expect(senderPage.locator("#upload-result")).toBeVisible({
    timeout: 90_000,
  });

  const shareUrl = await senderPage.locator("#share-url").inputValue();
  expect(singlePutCount).toBe(0);
  expect(batchPutCount).toBeGreaterThanOrEqual(20);
  expect(batchPutCount).toBeLessThanOrEqual(30);
  await senderCtx.close();

  const receiverCtx = await browser.newContext({ acceptDownloads: true });
  await receiverCtx.addInitScript(() => {
    delete (window as unknown as Record<string, unknown>).showSaveFilePicker;
  });
  const receiverPage = await receiverCtx.newPage();
  let batchGetCount = 0;
  receiverPage.on("request", (req) => {
    if (req.method() === "GET" && req.url().includes("/chunks?start=")) {
      batchGetCount++;
    }
  });

  await receiverPage.goto(shareUrl);
  const dlPromise = receiverPage.waitForEvent("download", { timeout: 90_000 });
  await receiverPage.click("#claim-btn");
  const dl = await dlPromise;
  const savedPath = join(workDir, "batch-100mb-out.bin");
  await dl.saveAs(savedPath);

  await expect(receiverPage.locator("#result-success")).toBeVisible({
    timeout: 30_000,
  });
  expect(await receiverPage.locator("#result-hash").textContent()).toBe(
    expectedSha256
  );
  const downloadedSha = createHash("sha256")
    .update(readFileSync(savedPath))
    .digest("hex");
  expect(downloadedSha).toBe(expectedSha256);
  expect(batchGetCount).toBeGreaterThanOrEqual(20);
  expect(batchGetCount).toBeLessThanOrEqual(30);
  await receiverCtx.close();
});

test("capabilities_404_falls_back_to_free_ui (v1.6.5 relay compat)", async ({
  browser,
}) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();

  // Simulate a v1.6.5 relay that does not implement GET /v1/capabilities
  await page.route("**/v1/capabilities", async (route) => {
    await route.fulfill({
      status: 404,
      contentType: "application/json",
      body: JSON.stringify({
        data: null,
        error: { code: "DROP_NOT_FOUND", message: "drop not found" },
        meta: {},
      }),
    });
  });

  const samplePath = join(workDir, "caps-fallback.bin");
  writeFileSync(samplePath, Buffer.from("v1.6.5 compat check"));

  await page.goto(`${baseUrl}/`);
  await expect(page.locator("#license-section")).toBeHidden();

  await page.setInputFiles("#file-input", samplePath);
  await page.click("#send-btn");
  await expect(page.locator("#upload-result")).toBeVisible({ timeout: 30_000 });
  const shareUrl = await page.locator("#share-url").inputValue();
  expect(shareUrl).toContain("/d/");
  expect(shareUrl).toContain("#");
  await ctx.close();
});

test("admin_tab_hidden_when_admin_disabled", async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();

  // Simulate a v1.7.1 relay without admin_enabled
  await page.route("**/v1/capabilities", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          require_license: false,
          free_max_ttl_secs: 172800,
          licensed_max_ttl_secs: 172800,
          max_drop_bytes: 104857600,
          max_total_bytes: 10737418240,
          max_batch_chunks: 64,
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.goto(`${baseUrl}/`);
  await expect(page.locator("#tab-admin")).toBeHidden();
  await ctx.close();
});

test("admin_panel_full_flow_keygen_issue_config_and_drops", async ({
  browser,
}) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();

  // Upload a small file first so Drops table has an entry
  const samplePath = join(workDir, "admin-drop-sample.bin");
  writeFileSync(samplePath, Buffer.from("admin panel e2e sample bytes"));
  await page.goto(`${baseUrl}/`);

  // Admin tab visible on localhost v1.8.0 relay
  await expect(page.locator("#tab-admin")).toBeVisible();

  await page.setInputFiles("#file-input", samplePath);
  await page.click("#send-btn");
  await expect(page.locator("#upload-result")).toBeVisible({ timeout: 30_000 });

  // Open Admin panel
  await page.click("#tab-admin");
  await expect(page.locator("#admin-view")).toBeVisible();
  const pkgVersion = JSON.parse(
    readFileSync(resolve(webDir, "package.json"), "utf8")
  ).version as string;
  await expect(page.locator("#admin-status-grid")).toContainText(pkgVersion);

  // Drops list shows the uploaded entry (16-char hex prefix)
  await expect(page.locator("#admin-drops-tbody tr").first()).toContainText(
    "ready"
  );

  // Keygen flow
  await expect(page.locator("#admin-keypair-unconfigured")).toBeVisible();
  await page.click("#admin-keygen-btn");
  await expect(page.locator("#admin-keypair-configured")).toBeVisible();
  const pubkeyVal = await page.locator("#admin-pubkey-input").inputValue();
  expect(pubkeyVal).toMatch(/^[A-Za-z0-9_-]{43}$/);

  // Private key material must NEVER appear in the DOM
  const bodyText = await page.evaluate(() => document.body.innerText);
  expect(bodyText).not.toContain("BEGIN PRIVATE KEY");

  // Issue license flow
  await page.click("#admin-issue-submit-btn");
  await expect(page.locator("#admin-issue-result")).toBeVisible();
  const blobVal = await page.locator("#admin-issue-blob").inputValue();
  expect(blobVal).toMatch(/^ndl1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);

  // Config flow: toggle require_license -> Save -> "Applied live."
  await page.check("#admin-config-require-license");
  await page.click("#admin-config-save-btn");
  await expect(page.locator("#admin-config-saved")).toBeVisible();
  await expect(page.locator("#admin-config-saved")).toContainText(
    "Applied live"
  );

  // Reset require_license back to false so subsequent tests are unaffected
  await page.uncheck("#admin-config-require-license");
  await page.click("#admin-config-save-btn");
  await expect(page.locator("#admin-config-saved")).toBeVisible();

  await ctx.close();
});

test("admin_error_visible_on_initial_401", async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();

  await page.route("**/v1/capabilities", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          require_license: false,
          free_max_ttl_secs: 172800,
          licensed_max_ttl_secs: 172800,
          max_drop_bytes: 104857600,
          max_total_bytes: 10737418240,
          max_batch_chunks: 64,
          admin_enabled: true,
          admin_auth_required: true,
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/admin/status", async (route) => {
    await route.fulfill({
      status: 401,
      contentType: "application/json",
      body: JSON.stringify({
        data: null,
        error: {
          code: "ADMIN_AUTH_REQUIRED",
          message: "admin authentication required",
        },
        meta: {},
      }),
    });
  });

  await page.route("**/admin/drops*", async (route) => {
    await route.fulfill({
      status: 401,
      contentType: "application/json",
      body: JSON.stringify({
        data: null,
        error: {
          code: "ADMIN_AUTH_REQUIRED",
          message: "admin authentication required",
        },
        meta: {},
      }),
    });
  });

  await page.goto(`${baseUrl}/`);
  await expect(page.locator("#tab-admin")).toBeVisible();
  await page.click("#tab-admin");

  await expect(page.locator("#admin-view")).toBeVisible();
  await expect(page.locator("#admin-auth-card")).toBeVisible();
  await page.fill("#admin-token-input", "wrong-token-value");
  await page.click("#admin-token-submit-btn");

  await expect(page.locator("#admin-error")).toBeVisible();
  await expect(page.locator("#admin-error-title")).toContainText(
    "ADMIN_AUTH_REQUIRED"
  );
  await expect(page.locator("#admin-reenter-token-btn")).toBeVisible();
  await expect(page.locator("#admin-auth-card")).toBeVisible();

  await ctx.close();
});

test("admin_token_cleared_on_401", async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();

  await page.route("**/v1/capabilities", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          require_license: false,
          free_max_ttl_secs: 172800,
          licensed_max_ttl_secs: 172800,
          max_drop_bytes: 104857600,
          max_total_bytes: 10737418240,
          max_batch_chunks: 64,
          admin_enabled: true,
          admin_auth_required: true,
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/admin/status", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          uptime_secs: 10,
          port: 8080,
          license_config: {
            configured: false,
            require_license: false,
            licensed_max_ttl_secs: 7776000,
            pubkey: null,
          },
          drops: { total: 0, ready: 0, claimed: 0, uploading: 0 },
          storage: { used_bytes: 0, max_bytes: 10737418240 },
          build: { version: "1.8.0" },
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/admin/drops*", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: { drops: [] },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/admin/config", async (route) => {
    await route.fulfill({
      status: 401,
      contentType: "application/json",
      body: JSON.stringify({
        data: null,
        error: {
          code: "ADMIN_AUTH_REQUIRED",
          message: "admin authentication required",
        },
        meta: {},
      }),
    });
  });

  await page.goto(`${baseUrl}/`);
  await expect(page.locator("#tab-admin")).toBeVisible();

  // First click shows inline admin token form (no window.prompt)
  await page.click("#tab-admin");
  await expect(page.locator("#admin-view")).toBeVisible();
  await expect(page.locator("#admin-auth-card")).toBeVisible();
  await page.fill("#admin-token-input", "token-attempt-1");
  await page.click("#admin-token-submit-btn");
  await expect(page.locator("#admin-auth-card")).toBeHidden();
  await expect(page.locator("#admin-lock-btn")).toBeVisible();

  // Trigger mutation that returns 401 -> clears adminToken, hides lock btn, re-shows inline form
  await page.click("#admin-config-save-btn");
  await expect(page.locator("#admin-error")).toBeVisible();
  await expect(page.locator("#admin-error-title")).toContainText(
    "ADMIN_AUTH_REQUIRED"
  );
  await expect(page.locator("#admin-auth-card")).toBeVisible();
  await expect(page.locator("#admin-lock-btn")).toBeHidden();

  // Leaving Admin tab clears any entered token as well
  await page.fill("#admin-token-input", "token-attempt-2");
  await page.click("#admin-token-submit-btn");
  await expect(page.locator("#admin-lock-btn")).toBeVisible();
  await page.click("#tab-send");
  await page.click("#tab-admin");
  await expect(page.locator("#admin-auth-card")).toBeVisible();
  await expect(page.locator("#admin-lock-btn")).toBeHidden();

  await ctx.close();
});

test("v1.9.0 password-protected send creates #p1. fragment and receive rejects wrong password without burning drop", async ({
  browser,
}) => {
  const payload = Buffer.from("password-protected-e2e-payload-v1.9.0");
  const expectedSha256 = createHash("sha256").update(payload).digest("hex");
  const inputPath = join(workDir, "pw-secret.txt");
  writeFileSync(inputPath, payload);

  // 1. Send with password
  const senderCtx = await browser.newContext({
    acceptDownloads: true,
    permissions: ["clipboard-read", "clipboard-write"],
  });
  const senderPage = await senderCtx.newPage();
  await senderPage.goto(`${baseUrl}/`);
  await senderPage.setInputFiles("#file-input", inputPath);
  await senderPage.fill("#send-password", "e2e-strong-passphrase");
  await senderPage.click("#send-btn");

  await expect(senderPage.locator("#upload-result")).toBeVisible({
    timeout: 45_000,
  });
  const shareUrl = await senderPage.locator("#share-url").inputValue();
  expect(shareUrl).toMatch(
    /^http:\/\/127\.0\.0\.1:\d+\/d\/[A-Za-z0-9_-]{22}#p1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{64}(&n=[A-Za-z0-9_-]+)?$/
  );
  await expect(senderPage.locator("#send-password-warning")).toBeVisible();
  await expect(senderPage.locator("#send-password")).toHaveValue("");
  await senderCtx.close();

  // 2. Receive: wrong password -> generic error, drop NOT claimed
  const recvCtx = await browser.newContext({
    acceptDownloads: true,
  });
  await recvCtx.addInitScript(() => {
    delete (window as unknown as Record<string, unknown>).showSaveFilePicker;
  });
  const recvPage = await recvCtx.newPage();
  let claimCalls = 0;
  recvPage.on("request", (req) => {
    if (req.url().includes("/claim")) {
      claimCalls += 1;
    }
  });

  await recvPage.goto(shareUrl);
  await expect(recvPage.locator("#receive-password-prompt")).toBeVisible();
  await expect(recvPage.locator("#receive-controls")).toBeHidden();

  await recvPage.fill("#receive-password", "wrong-passphrase");
  await recvPage.click("#receive-unlock-btn");
  await expect(recvPage.locator("#receive-password-error")).toContainText(
    "Invalid password or corrupted link",
    { timeout: 30_000 }
  );
  expect(claimCalls).toBe(0);
  await expect(recvPage.locator("#receive-controls")).toBeHidden();

  // 3. Re-opening the same URL still shows the password prompt (drop untouched),
  //    and entering the right password unlocks + downloads + matches SHA-256.
  await recvPage.goto(shareUrl);
  await expect(recvPage.locator("#receive-password-prompt")).toBeVisible();
  await recvPage.fill("#receive-password", "e2e-strong-passphrase");
  await recvPage.click("#receive-unlock-btn");

  await expect(recvPage.locator("#receive-controls")).toBeVisible({
    timeout: 30_000,
  });
  await expect(recvPage.locator("#receive-password-prompt")).toBeHidden();
  // In v2, filename is encrypted inside the stream (not in &n=), so pre-download
  // #save-as shows the neutral fallback until chunk 0 decrypts metadata.
  await expect(recvPage.locator("#save-as")).toHaveValue(
    /^nulldrop-[A-Za-z0-9_-]{8}\.bin$/
  );

  const downloadPromise = recvPage.waitForEvent("download", {
    timeout: 30_000,
  });
  await recvPage.click("#claim-btn");
  const download = await downloadPromise;
  const savedPath = join(workDir, "pw-secret-out.txt");
  await download.saveAs(savedPath);

  await expect(recvPage.locator("#result-success")).toContainText(
    "File saved.",
    { timeout: 15_000 }
  );
  await expect(recvPage.locator("#result-hash")).toHaveText(expectedSha256);
  expect(readFileSync(savedPath)).toEqual(payload);
  expect(claimCalls).toBeGreaterThanOrEqual(1);
  await recvCtx.close();
});

test("v1.9.0 send without password still produces legacy 43-char #DEK fragment", async ({
  browser,
}) => {
  const inputPath = join(workDir, "legacy-plain.txt");
  writeFileSync(inputPath, Buffer.from("legacy-unprotected"));

  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);
  await page.setInputFiles("#file-input", inputPath);
  await page.click("#send-btn");

  await expect(page.locator("#upload-result")).toBeVisible({
    timeout: 45_000,
  });
  const shareUrl = await page.locator("#share-url").inputValue();
  expect(shareUrl).toMatch(
    /^http:\/\/127\.0\.0\.1:\d+\/d\/[A-Za-z0-9_-]{22}#[A-Za-z0-9_-]{43}(&n=[A-Za-z0-9_-]+)?$/
  );
  await expect(page.locator("#send-password-warning")).toBeHidden();
  await ctx.close();
});

test("v1.10.0 language_toggle_switches_ui and reload re-detects without storage", async ({
  browser,
}) => {
  const ctx = await browser.newContext({ locale: "en-US" });
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);

  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  await expect(page.locator("#tab-send")).toHaveText("Send");
  await expect(page.locator("#tab-receive")).toHaveText("Receive");
  await expect(page.locator("#send-btn")).toHaveText("Encrypt and upload");

  // Select HU -> UI switches to Hungarian
  await page.selectOption("#lang-select", "hu");
  await expect(page.locator("html")).toHaveAttribute("lang", "hu");
  await expect(page.locator("#tab-send")).toHaveText("Küldés");
  await expect(page.locator("#tab-receive")).toHaveText("Fogadás");
  await expect(page.locator("#send-btn")).toHaveText("Titkosítás és feltöltés");

  // Zero browser storage invariant
  const storageState = await page.evaluate(() => ({
    localStorageLen: window.localStorage.length,
    sessionStorageLen: window.sessionStorage.length,
    cookie: document.cookie,
  }));
  expect(storageState.localStorageLen).toBe(0);
  expect(storageState.sessionStorageLen).toBe(0);
  expect(storageState.cookie).toBe("");

  // Reload -> re-detects from en-US locale (back to English)
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  await expect(page.locator("#tab-send")).toHaveText("Send");

  await ctx.close();
});

test("v1.10.0 hungarian_locale_auto_detect opens directly in Hungarian", async ({
  browser,
}) => {
  const ctx = await browser.newContext({ locale: "hu-HU" });
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);

  await expect(page.locator("html")).toHaveAttribute("lang", "hu");
  await expect(page.locator("#tab-send")).toHaveText("Küldés");
  await expect(page.locator("#tab-receive")).toHaveText("Fogadás");
  await expect(page.locator("h1").first()).toHaveText("Küldés");

  // Switch to EN manually
  await page.selectOption("#lang-select", "en");
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  await expect(page.locator("#tab-send")).toHaveText("Send");

  await ctx.close();
});

test("v2.1.0 bundle_send_and_receive creates 1 link for 3 files (including 0-byte) and downloads exact bytes", async ({
  browser,
}) => {
  const f1Path = join(workDir, "bundle-a.txt");
  const f2Path = join(workDir, "bundle-empty.bin");
  const f3Path = join(workDir, "bundle-b.txt");
  const content1 = Buffer.from("bundle payload alpha");
  const content2 = Buffer.alloc(0);
  const content3 = Buffer.from("bundle payload beta ".repeat(5000)); // > 64 KiB across chunks
  writeFileSync(f1Path, content1);
  writeFileSync(f2Path, content2);
  writeFileSync(f3Path, content3);

  const ctx = await browser.newContext({
    acceptDownloads: true,
    permissions: ["clipboard-read", "clipboard-write"],
  });
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);

  await page.setInputFiles("#file-input", [f1Path, f2Path, f3Path]);
  await expect(page.locator("#file-list")).toBeVisible();
  await expect(page.locator("#file-chip")).toBeHidden();

  await page.click("#send-btn");
  await expect(page.locator("#upload-result")).toBeVisible({
    timeout: 45_000,
  });
  await expect(page.locator("#upload-result-list")).toBeHidden();
  await expect(page.locator("#receipt-file")).toHaveText("3 files (bundle)");

  const shareUrl = await page.locator("#share-url").inputValue();
  expect(shareUrl).toMatch(
    /^http:\/\/127\.0\.0\.1:\d+\/d\/[A-Za-z0-9_-]{22}#[A-Za-z0-9_-]{43}$/
  );
  expect(shareUrl).not.toContain("&n=");
  await ctx.close();

  // Receive: claim once, see paper-manifest bundle table, download each file and verify bytes
  const recvCtx = await browser.newContext({ acceptDownloads: true });
  const recvPage = await recvCtx.newPage();
  await recvPage.goto(shareUrl);
  await recvPage.click("#claim-btn");

  await expect(recvPage.locator("#bundle-manifest")).toBeVisible({
    timeout: 30_000,
  });
  const rows = recvPage.locator("#bundle-manifest-tbody tr");
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0).locator(".bundle-manifest__name")).toHaveText(
    "bundle-a.txt"
  );
  await expect(rows.nth(1).locator(".bundle-manifest__name")).toHaveText(
    "bundle-empty.bin"
  );
  await expect(rows.nth(2).locator(".bundle-manifest__name")).toHaveText(
    "bundle-b.txt"
  );

  // Per-file Download buttons produce exact bytes
  const expectedFiles = [
    ["bundle-a.txt", content1],
    ["bundle-empty.bin", content2],
    ["bundle-b.txt", content3],
  ] as const;
  for (let i = 0; i < expectedFiles.length; i++) {
    const [expectedName, expectedBuf] = expectedFiles[i];
    const dlPromise = recvPage.waitForEvent("download");
    await rows.nth(i).locator("button").click();
    const dl = await dlPromise;
    expect(dl.suggestedFilename()).toBe(expectedName);
    const dlPath = await dl.path();
    expect(dlPath).toBeTruthy();
    expect(readFileSync(dlPath!)).toEqual(expectedBuf);
  }

  // Download all button triggers downloads for all 3 files
  const allDownloads: string[] = [];
  const allDone = new Promise<void>((resolveAll) => {
    recvPage.on("download", (dl) => {
      allDownloads.push(dl.suggestedFilename());
      if (allDownloads.length === 3) resolveAll();
    });
  });
  await recvPage.click("#bundle-download-all-btn");
  await allDone;
  expect(allDownloads.sort()).toEqual([
    "bundle-a.txt",
    "bundle-b.txt",
    "bundle-empty.bin",
  ]);

  await recvCtx.close();
});

test("v1.11.0 multi_file_cap_20_files truncates selection and sends 1 bundle of 20 files", async ({
  browser,
}) => {
  const paths: string[] = [];
  for (let i = 0; i < 25; i++) {
    const p = join(workDir, `cap-${i}.txt`);
    writeFileSync(p, `payload-${i}`);
    paths.push(p);
  }

  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);

  await page.setInputFiles("#file-input", paths);
  await expect(page.locator("#send-multifile-notice")).toBeVisible();
  await expect(page.locator("#send-multifile-notice")).toContainText("20");
  await expect(page.locator("#file-list .file-list__item")).toHaveCount(20);

  await page.click("#send-btn");
  await expect(page.locator("#upload-result")).toBeVisible({
    timeout: 60_000,
  });
  await expect(page.locator("#receipt-file")).toHaveText("20 files (bundle)");

  await ctx.close();
});

test("v1.11.0 pause_on_network_failure resumes and completes without browser storage", async ({
  browser,
}) => {
  const filePath = join(workDir, "pause-resume.bin");
  const payload = Buffer.alloc(128 * 1024, 0x5a);
  writeFileSync(filePath, payload);

  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);

  let failPuts = true;
  await page.route("**/v1/drops/*/chunks*", async (route) => {
    if (failPuts && route.request().method() === "PUT") {
      await route.abort("failed");
      return;
    }
    await route.continue();
  });

  await page.setInputFiles("#file-input", filePath);
  await page.click("#send-btn");

  // After fetchWithRetry exhausts retries, pause banner appears
  await expect(page.locator("#upload-pause-banner")).toBeVisible({
    timeout: 20_000,
  });

  // Zero browser storage invariant while paused
  const storageState = await page.evaluate(() => ({
    localStorageLen: window.localStorage.length,
    sessionStorageLen: window.sessionStorage.length,
    cookie: document.cookie,
  }));
  expect(storageState.localStorageLen).toBe(0);
  expect(storageState.sessionStorageLen).toBe(0);
  expect(storageState.cookie).toBe("");

  // Restore network and resume
  failPuts = false;
  await page.click("#upload-resume-btn");
  await expect(page.locator("#upload-pause-banner")).toBeHidden();
  await expect(page.locator("#upload-result")).toBeVisible({
    timeout: 30_000,
  });

  const shareUrl = await page.locator("#share-url").inputValue();
  expect(shareUrl).toMatch(/\/d\/[A-Za-z0-9_-]{22}#[A-Za-z0-9_-]{43}/);
  await ctx.close();
});

test("v1.11.0 cancel_paused_upload deletes drop and restores UI", async ({
  browser,
}) => {
  const filePath = join(workDir, "pause-cancel.bin");
  writeFileSync(filePath, Buffer.alloc(64 * 1024, 0x33));

  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);

  let capturedDropId = "";
  await page.route("**/v1/drops/*/chunks*", async (route) => {
    if (route.request().method() === "PUT") {
      const m = route.request().url().match(/\/v1\/drops\/([^/]+)\/chunks/);
      if (m) capturedDropId = m[1];
      await route.abort("failed");
      return;
    }
    await route.continue();
  });

  await page.setInputFiles("#file-input", filePath);
  await page.click("#send-btn");

  await expect(page.locator("#upload-pause-banner")).toBeVisible({
    timeout: 20_000,
  });
  expect(capturedDropId).toMatch(/^[A-Za-z0-9_-]{22}$/);

  await page.click("#upload-pause-cancel-btn");
  await expect(page.locator("#upload-pause-banner")).toBeHidden();
  await expect(page.locator("#send-btn")).toBeEnabled();

  // Verify the drop was deleted on the relay (claim returns 404 DROP_NOT_FOUND)
  const claimResp = await fetch(`${baseUrl}/v1/drops/${capturedDropId}/claim`, {
    method: "POST",
  });
  expect(claimResp.status).toBe(404);

  await ctx.close();
});

test("v1.11.0 multi_file_password_warning_shown and dynamic i18n toggle re-translates multi-file UI", async ({
  browser,
}) => {
  const f1Path = join(workDir, "pw-multi-1.txt");
  const f2Path = join(workDir, "pw-multi-2.txt");
  writeFileSync(f1Path, "secret batch 1");
  writeFileSync(f2Path, "secret batch 2");

  const ctx = await browser.newContext({
    locale: "en-US",
    permissions: ["clipboard-read", "clipboard-write"],
  });
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);

  await page.setInputFiles("#file-input", [f1Path, f2Path]);
  await expect(page.locator("#file-list .file-list__summary")).toContainText(
    "2 files selected"
  );

  // Toggle EN -> HU before upload: dynamic #file-list summary updates
  await page.selectOption("#lang-select", "hu");
  await expect(page.locator("#file-list .file-list__summary")).toContainText(
    "2 fájl kiválasztva"
  );
  await page.selectOption("#lang-select", "en");
  await expect(page.locator("#file-list .file-list__summary")).toContainText(
    "2 files selected"
  );

  // Enter password and send 2 files as 1 password-protected bundle
  await page.fill("#send-password", "batch-secret-pass");
  await page.click("#send-btn");

  await expect(page.locator("#upload-result")).toBeVisible({
    timeout: 45_000,
  });
  await expect(page.locator("#receipt-file")).toHaveText("2 files (bundle)");

  // Password warning & copy password button visible for bundle
  const pwWarn = page.locator("#send-password-warning");
  await expect(pwWarn).toBeVisible();
  await expect(pwWarn).toContainText("Share the password separately");
  await expect(page.locator("#send-copy-password-btn")).toBeVisible();

  // Toggle EN -> HU after upload: bundle receipt & password warning re-translate
  await page.selectOption("#lang-select", "hu");
  await expect(page.locator("#receipt-file")).toHaveText("2 fájl (csomag)");
  await expect(page.locator("#send-copy-password-btn")).toHaveText(
    "Jelszó másolása"
  );

  await ctx.close();
});

test("v1.14.0 text_mode_send_and_receive shows View as text preview and copies text", async ({
  browser,
}) => {
  const ctx = await browser.newContext({
    acceptDownloads: true,
    permissions: ["clipboard-read", "clipboard-write"],
  });
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);

  await page.click("#mode-text");
  await expect(page.locator("#text-mode-section")).toBeVisible();
  await expect(page.locator("#drop-zone")).toBeHidden();

  await page.fill("#secret-textarea", "hello secret <script>alert(1)</script>");
  await page.click("#send-btn");
  await expect(page.locator("#upload-result")).toBeVisible({ timeout: 30_000 });

  const shareUrl = await page.locator("#share-url").inputValue();
  // v2 text mode encrypts note.txt in stream metadata and omits &n= from URL fragment
  expect(shareUrl).not.toContain("&n=");
  await ctx.close();

  const recvCtx = await browser.newContext({
    acceptDownloads: true,
    permissions: ["clipboard-read", "clipboard-write"],
  });
  const recvPage = await recvCtx.newPage();
  await recvPage.goto(shareUrl);

  const dlPromise = recvPage.waitForEvent("download", { timeout: 30_000 });
  await recvPage.click("#claim-btn");
  const dl = await dlPromise;
  expect(dl.suggestedFilename()).toBe("note.txt");

  await expect(recvPage.locator("#view-as-text-btn")).toBeVisible({
    timeout: 15_000,
  });
  await recvPage.click("#view-as-text-btn");
  await expect(recvPage.locator("#text-preview")).toBeVisible();
  await expect(recvPage.locator("#text-preview-content")).toHaveValue(
    "hello secret <script>alert(1)</script>"
  );

  await recvPage.click("#text-preview-copy-btn");
  await expect(recvPage.locator("#text-preview-copy-btn")).toHaveText("Copied");
  const clip = await recvPage.evaluate(() => navigator.clipboard.readText());
  expect(clip).toBe("hello secret <script>alert(1)</script>");

  await recvCtx.close();
});

test("v1.14.0 text_mode_empty_fails shows validation error", async ({
  browser,
}) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);

  await page.click("#mode-text");
  await page.click("#send-btn");
  await expect(page.locator("#send-error")).toBeVisible();
  await expect(page.locator("#send-error-title")).toContainText(
    "Enter some text"
  );

  await ctx.close();
});

test("v1.14.0 diceware_generate populates password and unlocks protected text drop", async ({
  browser,
}) => {
  const ctx = await browser.newContext({
    permissions: ["clipboard-read", "clipboard-write"],
  });
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);

  await page.click("#diceware-generate-btn");
  await expect(page.locator("#diceware-output")).toBeVisible();
  const phrase = (await page.locator("#diceware-passphrase").textContent()) ?? "";
  expect(phrase.split("-").length).toBe(5);
  await expect(page.locator("#send-password")).toHaveValue(phrase);
  await expect(page.locator("#diceware-entropy")).toContainText("65 bits");

  await page.click("#diceware-copy-btn");
  await expect(page.locator("#diceware-copy-btn")).toHaveText("Copied");
  const clip = await page.evaluate(() => navigator.clipboard.readText());
  expect(clip).toBe(phrase);

  // Send a text drop protected by the generated passphrase
  await page.click("#mode-text");
  await page.fill("#secret-textarea", "diceware protected note");
  await page.click("#send-btn");
  await expect(page.locator("#upload-result")).toBeVisible({ timeout: 45_000 });

  const shareUrl = await page.locator("#share-url").inputValue();
  expect(shareUrl).toMatch(/#p1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{64}$/);
  expect(shareUrl).not.toContain("&n=");
  await ctx.close();

  // Receiver unlocks using the generated passphrase and views text
  const recvCtx = await browser.newContext({ acceptDownloads: true });
  await recvCtx.addInitScript(() => {
    delete (window as unknown as Record<string, unknown>).showSaveFilePicker;
  });
  const recvPage = await recvCtx.newPage();
  await recvPage.goto(shareUrl);
  await expect(recvPage.locator("#receive-password-prompt")).toBeVisible();
  await recvPage.fill("#receive-password", phrase);
  await recvPage.click("#receive-unlock-btn");
  await expect(recvPage.locator("#receive-controls")).toBeVisible({
    timeout: 30_000,
  });

  const dlPromise = recvPage.waitForEvent("download", { timeout: 30_000 });
  await recvPage.click("#claim-btn");
  await dlPromise;

  await expect(recvPage.locator("#view-as-text-btn")).toBeVisible({
    timeout: 15_000,
  });
  await recvPage.click("#view-as-text-btn");
  await expect(recvPage.locator("#text-preview-content")).toHaveValue(
    "diceware protected note"
  );
  await recvCtx.close();
});

test("v2.1.0 licensed bundle send succeeds with 1 single-use license and omit-filename uses synthetic names", async ({
  browser,
}) => {
  // Ensure keypair exists, issue 1 single-use license, enable require_license
  await fetch(`${baseUrl}/admin/keygen`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  const issueResp = await fetch(`${baseUrl}/admin/issue`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      tier: "pro",
      max_ttl_secs: 7776000,
      max_drop_bytes: 26843545600,
      valid_days: 30,
      max_uses: 1,
    }),
  });
  const issueJson = (await issueResp.json()) as { data: { blob: string } };
  const licenseBlob = issueJson.data.blob;

  await fetch(`${baseUrl}/admin/config`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ require_license: true }),
  });

  try {
    const f1Path = join(workDir, "lic-secret-1.txt");
    const f2Path = join(workDir, "lic-secret-2.txt");
    writeFileSync(f1Path, "licensed bundle one");
    writeFileSync(f2Path, "licensed bundle two");

    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    await page.goto(`${baseUrl}/`);

    await expect(page.locator("#license-section")).toBeVisible();
    await page.fill("#license-input", licenseBlob);
    await page.setInputFiles("#file-input", [f1Path, f2Path]);
    await expect(page.locator("#file-list .file-list__item")).toHaveCount(2);
    await page.check("#omit-filename-checkbox");

    await page.click("#send-btn");
    await expect(page.locator("#upload-result")).toBeVisible({
      timeout: 45_000,
    });
    const shareUrl = await page.locator("#share-url").inputValue();
    await ctx.close();

    // Receive shows synthetic names file-01.bin and file-02.bin
    const recvCtx = await browser.newContext();
    const recvPage = await recvCtx.newPage();
    await recvPage.goto(shareUrl);
    await recvPage.click("#claim-btn");
    await expect(recvPage.locator("#bundle-manifest")).toBeVisible({
      timeout: 30_000,
    });
    const names = recvPage.locator("#bundle-manifest-tbody .bundle-manifest__name");
    await expect(names).toHaveCount(2);
    await expect(names.nth(0)).toHaveText("file-01.bin");
    await expect(names.nth(1)).toHaveText("file-02.bin");
    await recvCtx.close();
  } finally {
    await fetch(`${baseUrl}/admin/config`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ require_license: false }),
    });
  }
});

test("v2.1.0 bundle send rejects case-insensitive duplicate filenames before PoW or drop creation", async ({
  browser,
}) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  let dropCalls = 0;
  page.on("request", (req) => {
    if (req.url().includes("/v1/pow/") || req.url().includes("/v1/drops")) {
      dropCalls += 1;
    }
  });

  await page.goto(`${baseUrl}/`);
  await page.setInputFiles("#file-input", [
    { name: "Report.txt", mimeType: "text/plain", buffer: Buffer.from("one") },
    { name: "report.txt", mimeType: "text/plain", buffer: Buffer.from("two") },
  ]);
  await page.click("#send-btn");

  await expect(page.locator("#send-error")).toBeVisible();
  await expect(page.locator("#send-error-title")).toContainText("Duplicate");
  expect(dropCalls).toBe(0);
  await ctx.close();
});

test("v2.1.0 bundle receive rejects tampered/traversal manifest without exposing files", async ({
  browser,
}) => {
  // Create a real v2 drop with a malicious traversal manifest using the built WASM module
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);

  const evilShareUrl = await page.evaluate(async () => {
    // Load the built WASM module directly from /assets/nulldrop_crypto_bg.wasm via app bundle
    const resp = await fetch("/v1/pow/challenge", { method: "POST" });
    const chalEnv = (await resp.json()) as {
      data: { nonce: string; difficulty: number };
    };
    const { nonce, difficulty } = chalEnv.data;

    // Solve PoW via the app's own pow-worker.js
    const counter = await new Promise<number>((resolvePow, rejectPow) => {
      const w = new Worker("/assets/pow-worker.js", { type: "module" });
      w.onmessage = (ev: MessageEvent<{ ok: boolean; counter?: number }>) => {
        w.terminate();
        if (ev.data.ok && typeof ev.data.counter === "number") {
          resolvePow(ev.data.counter);
        } else {
          rejectPow(new Error("pow failed"));
        }
      };
      w.postMessage({ nonce, difficulty });
    });

    const createResp = await fetch("/v1/drops", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pow: { nonce, counter } }),
    });
    const createEnv = (await createResp.json()) as {
      data: { drop_id: string };
    };
    const dropId = createEnv.data.drop_id;

    // Craft a valid v2 AES-GCM stream with traversal filename "../evil.txt"
    const dek = new Uint8Array(32);
    crypto.getRandomValues(dek);
    const salt = new Uint8Array(20);
    crypto.getRandomValues(salt);
    const noncePrefix = new Uint8Array(7);
    crypto.getRandomValues(noncePrefix);
    noncePrefix[0] |= 1;

    const preamble = new Uint8Array(40);
    preamble.set([0x4e, 0x44, 0x52, 0x50], 0); // NDRP
    preamble[4] = 0x02; // v2
    preamble.set([0x01, 0x00, 0x00], 5); // 65536
    preamble.set(salt, 8);
    preamble.set(noncePrefix, 32);

    const hkdfKey = await crypto.subtle.importKey(
      "raw",
      dek,
      "HKDF",
      false,
      ["deriveKey"]
    );
    const streamKey = await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt,
        info: new TextEncoder().encode("nulldrop/v2/segment"),
      },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"]
    );

    const payload = new TextEncoder().encode("pwned");
    const metaBytes = new TextEncoder().encode(
      JSON.stringify({
        kind: "bundle",
        files: [{ name: "../evil.txt", size: payload.length }],
      })
    );
    const pt = new Uint8Array(8 + 4 + metaBytes.length + payload.length);
    const dv = new DataView(pt.buffer);
    dv.setBigUint64(0, BigInt(payload.length), false);
    dv.setUint32(8, metaBytes.length, false);
    pt.set(metaBytes, 12);
    pt.set(payload, 12 + metaBytes.length);

    const iv = new Uint8Array(12);
    iv.set(noncePrefix, 0);
    iv[11] = 1; // index 0, final_flag = 1

    const ctBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: preamble },
      streamKey,
      pt
    );
    const wireChunk = new Uint8Array(40 + ctBuf.byteLength);
    wireChunk.set(preamble, 0);
    wireChunk.set(new Uint8Array(ctBuf), 40);

    const putResp = await fetch(`/v1/drops/${dropId}/chunks/0?final=true`, {
      method: "PUT",
      headers: { "Content-Type": "application/octet-stream" },
      body: wireChunk,
    });
    if (!putResp.ok) {
      throw new Error(`put failed: ${putResp.status}`);
    }

    const alpha =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let b64 = "";
    for (let i = 0; i < dek.length; i += 3) {
      const rem = dek.length - i;
      const n =
        (dek[i] << 16) |
        ((rem > 1 ? dek[i + 1] : 0) << 8) |
        (rem > 2 ? dek[i + 2] : 0);
      b64 += alpha[(n >>> 18) & 63] + alpha[(n >>> 12) & 63];
      if (rem > 1) b64 += alpha[(n >>> 6) & 63];
      if (rem > 2) b64 += alpha[n & 63];
    }
    return `${location.origin}/d/${dropId}#${b64}`;
  });

  await page.goto(evilShareUrl);
  await page.click("#claim-btn");

  await expect(page.locator("#result-error")).toBeVisible({ timeout: 20_000 });
  await expect(page.locator("#result-error-title")).toContainText("invalid");
  await expect(page.locator("#bundle-manifest")).toBeHidden();
  await expect(page.locator("#result-success")).toBeHidden();

  await ctx.close();
});

test("v2.4.0 theme toggle switches html[data-theme], uses zero storage, and has zero 320x568 overflow", async ({
  browser,
}) => {
  const ctx = await browser.newContext({
    viewport: { width: 320, height: 568 },
    colorScheme: "light",
    locale: "en-US",
  });
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);

  const toggle = page.locator("#theme-toggle");
  await expect(toggle).toBeVisible();
  await expect(toggle).toHaveText("Dark");
  await expect(toggle).toHaveAttribute("aria-pressed", "false");

  // Toggle to dark
  await toggle.click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(toggle).toHaveText("Light");
  await expect(toggle).toHaveAttribute("aria-pressed", "true");

  // Check zero overflow in dark mode at 320x568
  const darkOverflow = await page.evaluate(
    () => document.documentElement.scrollWidth > window.innerWidth
  );
  expect(darkOverflow).toBe(false);

  // Switch language to HU and verify toggle re-translates
  await page.selectOption("#lang-select", "hu");
  await expect(toggle).toHaveText("Világos");

  // Toggle back to light
  await toggle.click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(toggle).toHaveText("Sötét");
  await expect(toggle).toHaveAttribute("aria-pressed", "false");

  const lightOverflow = await page.evaluate(
    () => document.documentElement.scrollWidth > window.innerWidth
  );
  expect(lightOverflow).toBe(false);

  // Rule 7: zero browser storage / cookies
  const storage = await page.evaluate(() => ({
    localStorageLen: window.localStorage.length,
    sessionStorageLen: window.sessionStorage.length,
    cookie: document.cookie,
  }));
  expect(storage.localStorageLen).toBe(0);
  expect(storage.sessionStorageLen).toBe(0);
  expect(storage.cookie).toBe("");

  await ctx.close();
});

test("v2.4.0 copy CLI button copies POSIX-escaped command with .btn--copied feedback and shows crypto engine badge", async ({
  browser,
}) => {
  const inputPath = join(workDir, "cli-copy-sample.txt");
  writeFileSync(inputPath, Buffer.from("phase 22 copy cli payload"));

  const ctx = await browser.newContext({
    permissions: ["clipboard-read", "clipboard-write"],
  });
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);

  await page.setInputFiles("#file-input", inputPath);
  await page.click("#send-btn");
  await expect(page.locator("#upload-result")).toBeVisible({
    timeout: 30_000,
  });

  // Upload crypto engine badge should be populated (WebCrypto or WASM)
  await expect(page.locator("#upload-engine-badge")).toBeVisible();
  await expect(page.locator("#upload-engine-badge")).toContainText(
    /AES-256-GCM/
  );

  const shareUrl = await page.locator("#share-url").inputValue();
  const copyCliBtn = page.locator("#copy-cli-btn");
  await expect(copyCliBtn).toBeVisible();
  await copyCliBtn.click();
  await expect(copyCliBtn).toHaveText("Copied");
  await expect(copyCliBtn).toHaveClass(/btn--copied/);

  const clip = await page.evaluate(() => navigator.clipboard.readText());
  expect(clip).toBe(`nulldrop receive '${shareUrl}'`);

  await ctx.close();
});

test("v2.4.0 receive-tab local link opener validates origin, clears input immediately, gates /claim on click, and shows download engine badge", async ({
  browser,
}) => {
  const payload = Buffer.from("phase-22-receive-tab-local-open-payload");
  const expectedSha256 = createHash("sha256").update(payload).digest("hex");
  const inputPath = join(workDir, "local-open.txt");
  writeFileSync(inputPath, payload);

  // 1. Upload a file to obtain a valid same-origin share URL
  const senderCtx = await browser.newContext();
  const senderPage = await senderCtx.newPage();
  await senderPage.goto(`${baseUrl}/`);
  await senderPage.setInputFiles("#file-input", inputPath);
  await senderPage.click("#send-btn");
  await expect(senderPage.locator("#upload-result")).toBeVisible({
    timeout: 30_000,
  });
  const shareUrl = await senderPage.locator("#share-url").inputValue();
  await senderCtx.close();

  // 2. Open Receive tab on fresh context
  const recvCtx = await browser.newContext({ acceptDownloads: true });
  await recvCtx.addInitScript(() => {
    delete (window as unknown as Record<string, unknown>).showSaveFilePicker;
  });
  const page = await recvCtx.newPage();
  let claimCalls = 0;
  page.on("request", (req) => {
    if (req.url().includes("/claim")) {
      claimCalls += 1;
    }
  });

  await page.goto(`${baseUrl}/`);
  await page.click("#tab-receive");
  await expect(page.locator("#receive-link-form")).toBeVisible();

  // Cross-origin URL must be rejected cleanly and clear input
  await page.fill(
    "#receive-link-input",
    "https://evil.example/d/AAAAAAAAAAAAAAAAAAAAAA#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
  );
  await page.click("#receive-link-open-btn");
  await expect(page.locator("#receive-link-error")).toBeVisible();
  await expect(page.locator("#receive-link-error")).toContainText(
    "different relay"
  );
  await expect(page.locator("#receive-link-input")).toHaveValue("");
  expect(claimCalls).toBe(0);

  // Same-origin URL opens #receive-view, clears input, strips fragment, ZERO pre-click /claim
  await page.fill("#receive-link-input", shareUrl);
  await page.click("#receive-link-open-btn");
  await expect(page.locator("#receive-view")).toBeVisible();
  await expect(page.locator("#receive-info-view")).toBeHidden();
  await expect(page.locator("#receive-link-input")).toHaveValue("");
  const locAfterOpen = await page.evaluate(() => ({
    pathname: window.location.pathname,
    hash: window.location.hash,
  }));
  expect(locAfterOpen.pathname).toMatch(/^\/d\/[A-Za-z0-9_-]{22}$/);
  expect(locAfterOpen.hash).toBe("");
  expect(claimCalls).toBe(0);

  // Explicit #claim-btn click triggers download + engine badge + post-receive CTA
  const dlPromise = page.waitForEvent("download", { timeout: 30_000 });
  await page.click("#claim-btn");
  const dl = await dlPromise;
  expect(dl.suggestedFilename()).toBe("local-open.txt");

  await expect(page.locator("#result-success")).toBeVisible({
    timeout: 15_000,
  });
  await expect(page.locator("#result-hash")).toHaveText(expectedSha256);
  await expect(page.locator("#download-engine-badge")).toBeVisible();
  await expect(page.locator("#download-engine-badge")).toContainText(
    /AES-256-GCM/
  );
  await expect(page.locator("#receive-send-another-btn")).toBeVisible();
  expect(claimCalls).toBe(1);

  await recvCtx.close();
});

test("v2.5.0 7-language selector, 320px zero overflow, 3A SVG brand mark, 5-word Diceware, and framed QR/receipt layout", async ({
  browser,
}) => {
  const ctx = await browser.newContext({
    viewport: { width: 320, height: 568 },
    locale: "en-US",
  });
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);

  // Inline 3A SVG brand mark is visible
  await expect(page.locator(".app-header__brand svg.brand-mark")).toBeVisible();

  // Simplified 5-word Diceware (no #diceware-words-select dropdown)
  await expect(page.locator("#diceware-words-select")).toHaveCount(0);
  await page.click("#diceware-generate-btn");
  await expect(page.locator("#diceware-output")).toBeVisible();
  const phrase = (await page.locator("#diceware-passphrase").textContent()) ?? "";
  expect(phrase.split("-").length).toBe(5);
  await expect(page.locator("#diceware-entropy")).toContainText("65");

  // Cycle through all 7 locales, verifying html[lang], translated title, zero overflow, zero storage
  const localeChecks: Array<[string, string]> = [
    ["zh", "发送"],
    ["hi", "भेजें"],
    ["es", "Enviar"],
    ["fr", "Envoyer"],
    ["de", "Senden"],
    ["hu", "Küldés"],
    ["en", "Send"],
  ];
  for (const [code, expectedTitle] of localeChecks) {
    await page.selectOption("#lang-select", code);
    await expect(page.locator("html")).toHaveAttribute("lang", code);
    await expect(page.locator("#send-view .view-title")).toHaveText(
      expectedTitle
    );
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth
    );
    expect(overflow, `horizontal overflow in locale ${code} at 320x568`).toBe(
      false
    );
  }

  const storage = await page.evaluate(() => ({
    localStorageLen: window.localStorage.length,
    sessionStorageLen: window.sessionStorage.length,
    cookie: document.cookie,
  }));
  expect(storage.localStorageLen).toBe(0);
  expect(storage.sessionStorageLen).toBe(0);
  expect(storage.cookie).toBe("");

  // Upload a small file and verify framed QR card & separated bottom footer for #send-another-btn
  const samplePath = join(workDir, "v25-receipt.txt");
  writeFileSync(samplePath, Buffer.from("wave 23a receipt layout check"));
  await page.fill("#send-password", "");
  await page.setInputFiles("#file-input", samplePath);
  await page.click("#send-btn");
  await expect(page.locator("#upload-result")).toBeVisible({ timeout: 30_000 });
  await expect(page.locator("#qr-wrap.qr-card")).toBeVisible();
  await expect(page.locator("#qr-wrap .qr-card__hint")).toHaveText(
    "Scan to open on mobile"
  );
  await expect(
    page.locator(".upload-result__footer #send-another-btn")
  ).toBeVisible();
  await expect(
    page.locator(".upload-result__actions #send-another-btn")
  ).toHaveCount(0);

  await ctx.close();
});

test("v2.6.0 payment UI stays hidden when payment_enabled is false", async ({
  browser,
}) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto(`${baseUrl}/`);
  await expect(page.locator("#send-view")).toBeVisible();
  await expect(page.locator("#header-upgrade-btn")).toBeHidden();
  await expect(page.locator("#send-upgrade-banner")).toBeHidden();
  await ctx.close();
});

test("v2.6.0 payment modal, smart upgrade banner, #buy-claim strip, and license auto-fill", async ({
  browser,
}) => {
  // Mint a real Ed25519 license via the live relay's loopback admin API
  const keygenResp = await fetch(`${baseUrl}/admin/keygen`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  expect(keygenResp.status).toBe(200);
  const issueResp = await fetch(`${baseUrl}/admin/issue`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      tier: "plus",
      max_ttl_secs: 604800,
      max_drop_bytes: 5 * 1024 * 1024 * 1024,
      valid_days: 30,
      max_uses: 1,
    }),
  });
  expect(issueResp.status).toBe(200);
  const issueJson = (await issueResp.json()) as { data: { blob: string } };
  const mintedBlob = issueJson.data.blob;
  expect(mintedBlob.startsWith("ndl1.")).toBe(true);

  const ctx = await browser.newContext({
    viewport: { width: 320, height: 568 },
    locale: "en-US",
  });
  const page = await ctx.newPage();

  // Stub window.open so checkout popup does not steal focus in headless Chromium
  await page.addInitScript(() => {
    window.open = () => null;
  });

  await page.route("**/v1/capabilities", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          require_license: false,
          free_max_ttl_secs: 172800,
          licensed_max_ttl_secs: 7776000,
          max_drop_bytes: 1024,
          max_total_bytes: 10737418240,
          max_batch_chunks: 16,
          admin_enabled: false,
          admin_auth_required: false,
          payment_enabled: true,
          payment_url: "/buy",
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/buy/tiers", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          provider: "demo",
          tiers: [
            {
              id: "plus",
              label: "Plus",
              price_cents: 100,
              currency: "EUR",
              max_drop_bytes: 5368709120,
              max_ttl_secs: 604800,
              valid_days: 30,
            },
            {
              id: "pro",
              label: "Pro",
              price_cents: 300,
              currency: "EUR",
              max_drop_bytes: 26843545600,
              max_ttl_secs: 2592000,
              valid_days: 30,
            },
          ],
        },
        error: null,
        meta: {},
      }),
    });
  });

  let pollCount = 0;
  await page.route("**/buy/checkout", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          invoice_id: "demo_inv_e2e",
          claim_secret: "SecretClaimTokenForE2ETest123456",
          checkout_url: "/buy/demo-checkout/demo_inv_e2e",
          tier: "plus",
          amount_cents: 100,
          currency: "EUR",
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/buy/orders/demo_inv_e2e", async (route) => {
    const auth = route.request().headers()["authorization"] ?? "";
    expect(auth).toBe("Bearer SecretClaimTokenForE2ETest123456");
    pollCount += 1;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          status: "paid",
          tier: "plus",
          license_blob: mintedBlob,
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.goto(`${baseUrl}/`);
  await expect(page.locator("#header-upgrade-btn")).toBeVisible();
  await expect(page.locator("#quota-advanced-details")).toBeVisible();

  // Stage a 2 KiB file (exceeds mocked 1024-byte free cap) -> smart banner appears
  const oversizedPath = join(workDir, "v26-oversized.bin");
  writeFileSync(oversizedPath, Buffer.alloc(2048, 0x42));
  await page.setInputFiles("#file-input", oversizedPath);
  await expect(page.locator("#send-upgrade-banner")).toBeVisible();
  await expect(page.locator("#send-upgrade-banner-text")).toContainText("Plus");

  // Click upgrade banner -> modal opens with Plus selected -> continue -> paid -> use license
  await page.click("#send-upgrade-btn");
  await expect(page.locator("#payment-modal")).toBeVisible();
  const overflowModal = await page.evaluate(
    () => document.documentElement.scrollWidth > window.innerWidth
  );
  expect(overflowModal).toBe(false);

  await page.click("#payment-continue-btn");
  await expect(page.locator("#payment-step-ready")).toBeVisible({
    timeout: 10_000,
  });
  expect(pollCount).toBeGreaterThanOrEqual(1);
  await expect(page.locator("#payment-license-output")).toHaveValue(mintedBlob);

  await page.click("#payment-use-license-btn");
  await expect(page.locator("#payment-modal")).toBeHidden();
  await expect(page.locator("#license-input")).toHaveValue(mintedBlob);
  await expect(page.locator("#ttl-section")).toBeVisible();
  await expect(page.locator("#send-upgrade-banner")).toBeHidden();

  // Upload succeeds using the auto-filled license
  await page.click("#send-btn");
  await expect(page.locator("#upload-result")).toBeVisible({ timeout: 30_000 });

  // Verify #buy-claim= fragment is stripped immediately on full page load (redirect return)
  await page.goto("about:blank");
  await page.goto(
    `${baseUrl}/#buy-claim=demo_inv_e2e.SecretClaimTokenForE2ETest123456`
  );
  expect(await page.evaluate(() => window.location.hash)).toBe("");
  await expect(page.locator("#payment-step-ready")).toBeVisible({
    timeout: 10_000,
  });

  // Rule 7: zero browser storage / cookies
  const storage = await page.evaluate(() => ({
    localStorageLen: window.localStorage.length,
    sessionStorageLen: window.sessionStorage.length,
    cookie: document.cookie,
  }));
  expect(storage.localStorageLen).toBe(0);
  expect(storage.sessionStorageLen).toBe(0);
  expect(storage.cookie).toBe("");

  await ctx.close();
});

function createBlindCreditTestOracle(kid = "2027-01") {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicExponent: 65537,
  });
  const spkiDer = new Uint8Array(
    publicKey.export({ type: "spki", format: "der" })
  );
  const spkiB64 = Buffer.from(spkiDer).toString("base64url");
  const spkiSha256 = createHash("sha256").update(spkiDer).digest("hex");
  const jwk = privateKey.export({ format: "jwk" });

  const b64uToBigInt = (s: string): bigint => {
    const buf = Buffer.from(s, "base64url");
    let v = 0n;
    for (const b of buf) v = (v << 8n) | BigInt(b);
    return v;
  };
  const bigIntToBytes = (val: bigint, len: number): Buffer => {
    const out = Buffer.alloc(len);
    let v = val;
    for (let i = len - 1; i >= 0; i--) {
      out[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    return out;
  };
  const modPow = (base: bigint, exp: bigint, mod: bigint): bigint => {
    let res = 1n;
    let b = ((base % mod) + mod) % mod;
    let e = exp;
    while (e > 0n) {
      if ((e & 1n) === 1n) res = (res * b) % mod;
      e >>= 1n;
      b = (b * b) % mod;
    }
    return res;
  };

  const n = b64uToBigInt(jwk.n!);
  const d = b64uToBigInt(jwk.d!);

  const certPayloadB64 = Buffer.from(
    JSON.stringify({
      v: 1,
      kid,
      expires_at: "2027-04-01T00:00:00Z",
      rsa_spki_b64: spkiB64,
    })
  ).toString("base64url");
  const fakeEdSigB64 = Buffer.alloc(64, 0x44).toString("base64url");
  const cert = `ndec1.${certPayloadB64}.${fakeEdSigB64}`;

  const blindSign = (blindedB64: string): string => {
    const m = b64uToBigInt(blindedB64);
    expect(m > 1n && m < n).toBe(true);
    const z = modPow(m, d, n);
    return bigIntToBytes(z, 256).toString("base64url");
  };

  const verifyCreditToken = (token: string): string => {
    expect(token.length).toBe(442);
    const parts = token.split(".");
    expect(parts.length).toBe(4);
    expect(parts[0]).toBe("ndc1");
    expect(parts[1]).toBe(kid);
    const preparedMsg = Buffer.from(parts[2], "base64url");
    const sig = Buffer.from(parts[3], "base64url");
    expect(preparedMsg.length).toBe(64);
    expect(sig.length).toBe(256);
    const ok = cryptoVerify(
      "sha384",
      preparedMsg,
      {
        key: publicKey,
        padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
        saltLength: 48,
      },
      sig
    );
    expect(ok).toBe(true);
    return createHash("sha256").update(preparedMsg).digest("hex");
  };

  return {
    kid,
    spkiB64,
    spkiSha256,
    cert,
    blindSign,
    verifyCreditToken,
  };
}

test("v2.7.0 blind credits: explicit-click mint, .ndcredits passbook, multi-drop spend, 320px zero overflow, and zero storage", async ({
  browser,
}) => {
  const oracle = createBlindCreditTestOracle("2027-01");
  const usedNullifiers = new Set<string>();
  const spentTokens: string[] = [];
  let epochPinnedOnRelay = false;
  let mintCalls = 0;

  const ctx = await browser.newContext({
    viewport: { width: 320, height: 568 },
    acceptDownloads: true,
    locale: "en-US",
  });
  const page = await ctx.newPage();

  await page.addInitScript(() => {
    window.open = () => null;
  });

  await page.route("**/v1/capabilities", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          require_license: false,
          free_max_ttl_secs: 172800,
          licensed_max_ttl_secs: 7776000,
          max_drop_bytes: 1024,
          max_total_bytes: 10737418240,
          max_batch_chunks: 16,
          admin_enabled: false,
          admin_auth_required: false,
          payment_enabled: true,
          payment_url: "/buy",
          credits_enabled: true,
          credit_unit_bytes: 1073741824,
          max_credits_per_drop: 200,
          credit_ttl_long_multiplier: 2,
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/v1/credits/epochs", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          epochs: epochPinnedOnRelay
            ? [
                {
                  kid: oracle.kid,
                  spki_sha256: oracle.spkiSha256,
                  expires_at: "2027-04-01T00:00:00Z",
                },
              ]
            : [],
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/buy/tiers", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          provider: "demo",
          tiers: [
            {
              id: "plus",
              label: "Plus",
              price_cents: 100,
              currency: "EUR",
              credits: 5,
              max_drop_bytes: 5402263552,
              max_ttl_secs: 604800,
              valid_days: 30,
            },
          ],
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/buy/epochs", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          epochs: [
            {
              kid: oracle.kid,
              expires_at: "2027-04-01T00:00:00Z",
              rsa_spki_b64: oracle.spkiB64,
              spki_sha256: oracle.spkiSha256,
              cert: oracle.cert,
            },
          ],
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/buy/checkout", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          invoice_id: "demo_inv_credits_e2e",
          claim_secret: "SecretClaimTokenCreditsE2E123456",
          checkout_url: "/buy/demo-checkout/demo_inv_credits_e2e",
          expires_at: "2027-01-02T00:00:00Z",
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/buy/orders/demo_inv_credits_e2e", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          invoice_id: "demo_inv_credits_e2e",
          tier: "plus",
          units: 5,
          status: "paid",
          expires_at: "2027-01-02T00:00:00Z",
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/buy/orders/demo_inv_credits_e2e/mint", async (route) => {
    mintCalls += 1;
    const reqJson = route.request().postDataJSON() as {
      kid: string;
      blinded_messages: string[];
    };
    expect(reqJson.kid).toBe(oracle.kid);
    expect(reqJson.blinded_messages.length).toBe(5);
    const blindSigs = reqJson.blinded_messages.map((m) => oracle.blindSign(m));
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          kid: oracle.kid,
          epoch_cert: oracle.cert,
          blind_signatures: blindSigs,
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/v1/drops", async (route) => {
    if (route.request().method() !== "POST") {
      await route.continue();
      return;
    }
    const body = route.request().postDataJSON() as {
      pow: { nonce: string; counter: number };
      ttl_secs?: number;
      license?: string;
      credits?: string[];
      epoch_cert?: string;
    };
    expect(body.license).toBeUndefined();
    expect(Array.isArray(body.credits)).toBe(true);
    expect(body.credits!.length).toBe(1);
    if (!epochPinnedOnRelay) {
      expect(body.epoch_cert).toBe(oracle.cert);
      epochPinnedOnRelay = true;
    }
    const tok = body.credits![0];
    const nullifier = oracle.verifyCreditToken(tok);
    expect(usedNullifiers.has(nullifier)).toBe(false);
    usedNullifiers.add(nullifier);
    spentTokens.push(tok);

    // Strip credits fields and forward PoW to real in-process relay
    await route.continue({
      postData: JSON.stringify({ pow: body.pow }),
    });
  });

  await page.goto(`${baseUrl}/`);
  await expect(page.locator("#credits-section")).toBeVisible();
  await expect(page.locator("#buy-credits-btn")).toBeVisible();
  await expect(page.locator("#credits-balance-badge")).toHaveText(
    "No quota loaded"
  );

  // 1. Buy Plus (5 credits) -> poll confirms paid -> MUST NOT auto-mint
  await page.click("#buy-credits-btn");
  await expect(page.locator("#payment-modal")).toBeVisible();
  await page.click("#payment-continue-btn");
  await expect(page.locator("#payment-step-mint")).toBeVisible({
    timeout: 10_000,
  });
  expect(mintCalls).toBe(0);
  await expect(page.locator("#payment-mint-btn")).toBeVisible();

  const modalOverflow = await page.evaluate(
    () => document.documentElement.scrollWidth > window.innerWidth
  );
  expect(modalOverflow).toBe(false);

  // 2. Explicit click on #payment-mint-btn blinds, mints, unblinds, verifies, and downloads .ndcredits
  const mintDlPromise = page.waitForEvent("download");
  await page.click("#payment-mint-btn");
  const mintDl = await mintDlPromise;
  expect(mintDl.suggestedFilename()).toBe("nulldrop-credits-2027-01.ndcredits");
  const mintedPath = join(workDir, "e2e-minted.ndcredits");
  await mintDl.saveAs(mintedPath);
  const mintedText = readFileSync(mintedPath, "utf8");
  expect(mintedText).toContain("# NullDrop Quota Credits");
  expect(mintedText).toContain(`# epoch_cert:2027-01:${oracle.cert}`);
  expect(
    mintedText
      .split("\n")
      .filter((l) => l.startsWith("ndc1.2027-01.")).length
  ).toBe(5);
  expect(mintCalls).toBe(1);

  // Post-mint success screen appears inside the modal with loaded GiB, backup filename hint, and opt-in checkbox sync
  await expect(page.locator("#payment-step-mint-done")).toBeVisible();
  await expect(page.locator("#payment-mint-done-title")).toContainText("5.0 GiB");
  await expect(page.locator("#payment-mint-done-hint")).toContainText(
    "nulldrop-credits-2027-01.ndcredits"
  );
  await expect(page.locator("#payment-mint-remember-checkbox")).not.toBeChecked();
  const mintDoneOverflow = await page.evaluate(
    () => document.documentElement.scrollWidth > window.innerWidth
  );
  expect(mintDoneOverflow).toBe(false);

  // Test bidirectional sync of #payment-mint-remember-checkbox <-> #credits-remember-checkbox, then uncheck to preserve zero-storage default
  await page.check("#payment-mint-remember-checkbox");
  await expect(page.locator("#credits-remember-checkbox")).toBeChecked();
  expect(await page.evaluate(() => Object.keys(window.localStorage))).toEqual([
    "nulldrop_passbook_v1",
  ]);
  await page.uncheck("#payment-mint-remember-checkbox");
  await expect(page.locator("#credits-remember-checkbox")).not.toBeChecked();
  expect(await page.evaluate(() => window.localStorage.length)).toBe(0);

  await page.click("#payment-mint-done-close-btn");
  await expect(page.locator("#payment-modal")).toBeHidden();
  await expect(page.locator("#credits-balance-badge")).toHaveText(
    "5.0 GiB available"
  );
  await expect(page.locator("#download-remaining-credits-btn")).toBeVisible();
  await expect(page.locator("#ttl-section")).toBeVisible();

  // 3. Stage Drop 1 (2 KiB > 1024 free limit) -> upgrade banner stays hidden because credits cover it
  const drop1Path = join(workDir, "credits-drop1.bin");
  writeFileSync(drop1Path, Buffer.alloc(2048, 0x31));
  await page.setInputFiles("#file-input", drop1Path);
  await expect(page.locator("#send-upgrade-banner")).toBeHidden();
  await expect(page.locator("#credits-cost-estimate")).toContainText(
    "1.0 GiB"
  );

  await page.click("#send-btn");
  await expect(page.locator("#upload-result")).toBeVisible({ timeout: 30_000 });
  expect(spentTokens.length).toBe(1);

  // Remaining credits stay intact on UI + persistent download CTA + beforeunload active
  await expect(page.locator("#credits-balance-badge")).toHaveText(
    "4.0 GiB available"
  );
  await expect(page.locator("#receipt-credits-banner")).toBeVisible();
  await expect(page.locator("#receipt-credits-remaining")).toContainText(
    "4.0 GiB"
  );
  await expect(page.locator("#download-remaining-credits-btn")).toContainText(
    "4.0 GiB"
  );
  const unsavedBeforeDl = await page.evaluate(() => {
    const ev = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(ev);
    return ev.defaultPrevented;
  });
  expect(unsavedBeforeDl).toBe(true);

  const remDlPromise = page.waitForEvent("download");
  await page.click("#receipt-download-credits-btn");
  const remDl = await remDlPromise;
  const remPath = join(workDir, "e2e-remaining-4.ndcredits");
  await remDl.saveAs(remPath);
  const remText = readFileSync(remPath, "utf8");
  expect(
    remText.split("\n").filter((l) => l.startsWith("ndc1.2027-01.")).length
  ).toBe(4);
  expect(remText).not.toContain(spentTokens[0]);

  const unsavedAfterDl = await page.evaluate(() => {
    const ev = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(ev);
    return ev.defaultPrevented;
  });
  expect(unsavedAfterDl).toBe(false);

  // 4. Clear, reload remaining 4-credit passbook via #credits-file-input, and send Drop 2
  await page.click("#send-another-btn");
  await page.click("#credits-clear-btn");
  await expect(page.locator("#credits-balance-badge")).toHaveText(
    "No quota loaded"
  );
  await page.setInputFiles("#credits-file-input", remPath);
  await expect(page.locator("#credits-balance-badge")).toHaveText(
    "4.0 GiB available"
  );

  const drop2Path = join(workDir, "credits-drop2.bin");
  writeFileSync(drop2Path, Buffer.alloc(2048, 0x32));
  await page.setInputFiles("#file-input", drop2Path);
  await page.click("#send-btn");
  await expect(page.locator("#upload-result")).toBeVisible({ timeout: 30_000 });
  expect(spentTokens.length).toBe(2);
  expect(spentTokens[1]).not.toBe(spentTokens[0]);
  await expect(page.locator("#credits-balance-badge")).toHaveText(
    "3.0 GiB available"
  );

  // Assert zero horizontal overflow at 320x568 and zero browser storage (Rule 7)
  const finalCheck = await page.evaluate(async () => {
    const overflow =
      document.documentElement.scrollWidth > window.innerWidth;
    const dbs =
      typeof indexedDB !== "undefined" &&
      typeof indexedDB.databases === "function"
        ? await indexedDB.databases()
        : [];
    return {
      overflow,
      localStorageLen: window.localStorage.length,
      sessionStorageLen: window.sessionStorage.length,
      cookie: document.cookie,
      indexedDbCount: dbs.length,
    };
  });
  expect(finalCheck.overflow).toBe(false);
  expect(finalCheck.localStorageLen).toBe(0);
  expect(finalCheck.sessionStorageLen).toBe(0);
  expect(finalCheck.cookie).toBe("");
  expect(finalCheck.indexedDbCount).toBe(0);

  await ctx.close();
});

test("v2.7.0 403 CREDIT_USED halts immediately without auto-skipping to another credit", async ({
  browser,
}) => {
  const mkToken = (fill: number) =>
    `ndc1.2027-01.${Buffer.alloc(64, fill).toString("base64url")}.${Buffer.alloc(256, fill + 1).toString("base64url")}`;
  const tok1 = mkToken(0x11);
  const tok2 = mkToken(0x22);
  const fakeCert = `ndec1.${Buffer.from(JSON.stringify({ v: 1, kid: "2027-01" })).toString("base64url")}.${Buffer.alloc(64, 0x33).toString("base64url")}`;
  const passbookText = `# NullDrop Quota Credits\n# epoch_cert:2027-01:${fakeCert}\n${tok1}\n${tok2}\n`;

  const ctx = await browser.newContext({ locale: "en-US" });
  const page = await ctx.newPage();

  await page.route("**/v1/capabilities", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          require_license: false,
          free_max_ttl_secs: 172800,
          licensed_max_ttl_secs: 7776000,
          max_drop_bytes: 104857600,
          max_total_bytes: 10737418240,
          max_batch_chunks: 16,
          credits_enabled: true,
          credit_unit_bytes: 1073741824,
          max_credits_per_drop: 200,
          credit_ttl_long_multiplier: 2,
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/v1/credits/epochs", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ data: { epochs: [] }, error: null, meta: {} }),
    });
  });

  let dropPosts = 0;
  await page.route("**/v1/drops", async (route) => {
    if (route.request().method() !== "POST") {
      await route.continue();
      return;
    }
    dropPosts += 1;
    const body = route.request().postDataJSON() as {
      pow: { nonce: string; counter: number };
      credits?: string[];
    };
    if (dropPosts === 1) {
      expect(body.credits).toEqual([tok1]);
      await route.fulfill({
        status: 403,
        contentType: "application/json",
        body: JSON.stringify({
          data: null,
          error: { code: "CREDIT_USED", message: "credit already spent" },
          meta: {},
        }),
      });
      return;
    }
    expect(body.credits).toEqual([tok2]);
    await route.continue({
      postData: JSON.stringify({ pow: body.pow }),
    });
  });

  await page.goto(`${baseUrl}/`);
  await page.click("#quota-advanced-details > summary");
  await page.fill("#credits-paste-input", passbookText);
  await expect(page.locator("#credits-balance-badge")).toHaveText(
    "2.0 GiB available"
  );

  const samplePath = join(workDir, "credit-used-halt.bin");
  writeFileSync(samplePath, Buffer.from("halt without probing"));
  await page.setInputFiles("#file-input", samplePath);
  await page.click("#send-btn");

  // Halts immediately on 403 CREDIT_USED with privacy warning and NO automatic 2nd POST
  await expect(page.locator("#credit-used-warning")).toBeVisible({
    timeout: 15_000,
  });
  await expect(page.locator("#credit-used-warning")).toContainText("Tor");
  expect(dropPosts).toBe(1);

  // Explicit user opt-in removes tok1 and unlocks form (still no auto-retry on create);
  // user then clicks #send-btn explicitly to upload with tok2
  await page.click("#credit-used-skip-btn");
  await expect(page.locator("#credit-used-warning")).toBeHidden();
  await expect(page.locator("#credits-balance-badge")).toHaveText(
    "1.0 GiB available"
  );
  expect(dropPosts).toBe(1);

  await page.click("#send-btn");
  await expect(page.locator("#upload-result")).toBeVisible({ timeout: 30_000 });
  expect(dropPosts).toBe(2);
  await expect(page.locator("#credits-balance-badge")).toHaveText(
    "No quota loaded"
  );

  await ctx.close();
});

test("v2.7.0 key-tagging mismatch between /buy/epochs and /v1/credits/epochs aborts mint", async ({
  browser,
}) => {
  const oracle = createBlindCreditTestOracle("2027-01");
  let mintCalled = 0;

  const ctx = await browser.newContext({ locale: "en-US" });
  const page = await ctx.newPage();
  await page.addInitScript(() => {
    window.open = () => null;
  });

  await page.route("**/v1/capabilities", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          require_license: false,
          free_max_ttl_secs: 172800,
          licensed_max_ttl_secs: 7776000,
          max_drop_bytes: 1024,
          max_total_bytes: 10737418240,
          max_batch_chunks: 16,
          payment_enabled: true,
          payment_url: "/buy",
          credits_enabled: true,
          credit_unit_bytes: 1073741824,
          max_credits_per_drop: 200,
          credit_ttl_long_multiplier: 2,
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/v1/credits/epochs", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          epochs: [
            {
              kid: oracle.kid,
              spki_sha256: "ff".repeat(32), // Deliberate mismatch with vending key
              expires_at: "2027-04-01T00:00:00Z",
            },
          ],
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/buy/tiers", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          provider: "demo",
          tiers: [
            {
              id: "plus",
              label: "Plus",
              price_cents: 100,
              currency: "EUR",
              credits: 5,
              max_drop_bytes: 5402263552,
              max_ttl_secs: 604800,
              valid_days: 30,
            },
          ],
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/buy/epochs", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          epochs: [
            {
              kid: oracle.kid,
              expires_at: "2027-04-01T00:00:00Z",
              rsa_spki_b64: oracle.spkiB64,
              spki_sha256: oracle.spkiSha256,
              cert: oracle.cert,
            },
          ],
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/buy/checkout", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          invoice_id: "demo_inv_tag",
          claim_secret: "SecretClaimTokenTagTest1234567890",
          checkout_url: "/buy/demo-checkout/demo_inv_tag",
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/buy/orders/demo_inv_tag", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          invoice_id: "demo_inv_tag",
          tier: "plus",
          units: 5,
          status: "paid",
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/buy/orders/demo_inv_tag/mint", async (route) => {
    mintCalled += 1;
    await route.abort();
  });

  await page.goto(`${baseUrl}/`);
  await page.click("#buy-credits-btn");
  await page.click("#payment-continue-btn");
  await expect(page.locator("#payment-step-mint")).toBeVisible({
    timeout: 10_000,
  });
  await page.click("#payment-mint-btn");

  await expect(page.locator("#payment-modal-error")).toBeVisible({
    timeout: 10_000,
  });
  await expect(page.locator("#payment-modal-error")).toContainText(
    "key-tagging"
  );
  expect(mintCalled).toBe(0);

  await ctx.close();
});

test("v2.7.0 ttl_multiplier=2 odd credits_attached split-epoch mid-stream attach spends exact 4 credits without over-burning", async ({
  browser,
}) => {
  const mkTok = (kid: string, fill: number) =>
    `ndc1.${kid}.${Buffer.alloc(64, fill).toString("base64url")}.${Buffer.alloc(256, fill + 1).toString("base64url")}`;
  const mkCert = (kid: string) =>
    `ndec1.${Buffer.from(JSON.stringify({ v: 1, kid })).toString("base64url")}.${Buffer.alloc(64, 0x55).toString("base64url")}`;

  const tokA1 = mkTok("2027-01", 0x11);
  const tokA2 = mkTok("2027-01", 0x12);
  const tokB1 = mkTok("2027-02", 0x21);
  const tokC1 = mkTok("2027-03", 0x31);
  const passbook = [
    "# NullDrop Quota Credits",
    `# epoch_cert:2027-02:${mkCert("2027-02")}`,
    `# epoch_cert:2027-03:${mkCert("2027-03")}`,
    tokA1,
    tokA2,
    tokB1,
    tokC1,
    "",
  ].join("\n");

  const ctx = await browser.newContext({ locale: "en-US" });
  const page = await ctx.newPage();

  await page.route("**/v1/capabilities", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          require_license: false,
          free_max_ttl_secs: 172800,
          licensed_max_ttl_secs: 7776000,
          max_drop_bytes: 1024,
          max_total_bytes: 10737418240,
          max_batch_chunks: 16,
          credits_enabled: true,
          credit_unit_bytes: 65536,
          max_credits_per_drop: 200,
          credit_ttl_long_multiplier: 2,
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/v1/credits/epochs", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          epochs: [
            {
              kid: "2027-01",
              spki_sha256: "aa".repeat(32),
              expires_at: "2027-04-01T00:00:00Z",
            },
          ],
        },
        error: null,
        meta: {},
      }),
    });
  });

  const attachBatches: string[][] = [];
  let attachedCount = 0;

  await page.route("**/v1/drops", async (route) => {
    if (route.request().method() !== "POST") {
      await route.continue();
      return;
    }
    const body = route.request().postDataJSON() as {
      pow: { nonce: string; counter: number };
      ttl_secs?: number;
      credits?: string[];
    };
    expect(body.ttl_secs).toBe(7776000);
    expect(body.credits).toEqual([tokA1, tokA2]);
    attachedCount = 2;
    await route.continue({
      postData: JSON.stringify({ pow: body.pow }),
    });
  });

  await page.route("**/v1/drops/*/credits", async (route) => {
    const body = route.request().postDataJSON() as {
      credits: string[];
      epoch_cert?: string;
    };
    attachBatches.push(body.credits);
    attachedCount += body.credits.length;
    // With ttl_multiplier = 2 and unit = 65536:
    // 3 credits -> floor(3/2)=1 unit -> 70144 bytes; 4 credits -> 2 units -> 136192 bytes
    const maxDropBytes = attachedCount >= 4 ? 136192 : 70144;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          credits_attached: attachedCount,
          max_drop_bytes: maxDropBytes,
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.goto(`${baseUrl}/`);
  await page.click("#quota-advanced-details > summary");
  await page.fill("#credits-paste-input", passbook);
  await expect(page.locator("#credits-balance-badge")).toContainText(
    "available"
  );

  // Select 90-day retention (ttl_multiplier = 2) and stage a 72,000-byte file (wire > 70,144 -> 2 units = 4 credits)
  await page.selectOption("#ttl-selector", "7776000");
  const samplePath = join(workDir, "split-epoch-90d.bin");
  writeFileSync(samplePath, Buffer.alloc(72_000, 0x7a));
  await page.setInputFiles("#file-input", samplePath);
  await expect(page.locator("#credits-cost-estimate")).toContainText("2×");

  await page.click("#send-btn");
  await expect(page.locator("#upload-result")).toBeVisible({ timeout: 30_000 });

  expect(attachBatches).toEqual([[tokB1], [tokC1]]);
  expect(attachedCount).toBe(4);
  await expect(page.locator("#credits-balance-badge")).toHaveText(
    "No quota loaded"
  );

  await ctx.close();
});

test("v2.7.0 unpinned epoch missing epoch_cert fails locally before PoW, and #buy-claim= redirect lands on Mint Credits Here", async ({
  browser,
}) => {
  const oracle = createBlindCreditTestOracle("2027-01");
  const uncertifiedTok = `ndc1.2027-05.${Buffer.alloc(64, 0x41).toString("base64url")}.${Buffer.alloc(256, 0x42).toString("base64url")}`;
  let powCalls = 0;
  let mintCalls = 0;

  const ctx = await browser.newContext({
    acceptDownloads: true,
    locale: "en-US",
  });
  const page = await ctx.newPage();

  await page.route("**/v1/capabilities", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          require_license: false,
          free_max_ttl_secs: 172800,
          licensed_max_ttl_secs: 7776000,
          max_drop_bytes: 1024,
          max_total_bytes: 10737418240,
          max_batch_chunks: 16,
          payment_enabled: true,
          payment_url: "/buy",
          credits_enabled: true,
          credit_unit_bytes: 1073741824,
          max_credits_per_drop: 200,
          credit_ttl_long_multiplier: 2,
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/v1/credits/epochs", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ data: { epochs: [] }, error: null, meta: {} }),
    });
  });

  await page.route("**/v1/pow/challenge", async (route) => {
    powCalls += 1;
    await route.continue();
  });

  await page.route("**/buy/tiers", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          provider: "demo",
          tiers: [
            {
              id: "plus",
              label: "Plus",
              price_cents: 100,
              currency: "EUR",
              credits: 5,
              max_drop_bytes: 5402263552,
              max_ttl_secs: 604800,
              valid_days: 30,
            },
          ],
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/buy/epochs", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          epochs: [
            {
              kid: oracle.kid,
              expires_at: "2027-04-01T00:00:00Z",
              rsa_spki_b64: oracle.spkiB64,
              spki_sha256: oracle.spkiSha256,
              cert: oracle.cert,
            },
          ],
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/buy/orders/demo_inv_redir", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          invoice_id: "demo_inv_redir",
          tier: "plus",
          units: 5,
          status: "paid",
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.route("**/buy/orders/demo_inv_redir/mint", async (route) => {
    mintCalls += 1;
    const reqJson = route.request().postDataJSON() as {
      kid: string;
      blinded_messages: string[];
    };
    const blindSigs = reqJson.blinded_messages.map((m) => oracle.blindSign(m));
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          kid: oracle.kid,
          epoch_cert: oracle.cert,
          blind_signatures: blindSigs,
        },
        error: null,
        meta: {},
      }),
    });
  });

  // 1. Unpinned epoch missing # epoch_cert: fails locally before PoW
  await page.goto(`${baseUrl}/`);
  await page.click("#quota-advanced-details > summary");
  await page.fill("#credits-paste-input", uncertifiedTok);
  const samplePath = join(workDir, "missing-epoch-cert.bin");
  writeFileSync(samplePath, Buffer.from("missing cert check"));
  await page.setInputFiles("#file-input", samplePath);
  await page.click("#send-btn");

  await expect(page.locator("#send-error")).toBeVisible({ timeout: 10_000 });
  await expect(page.locator("#send-error-code")).toHaveText("400");
  expect(powCalls).toBe(0);

  // 2. #buy-claim= redirect in credits_enabled mode lands on Mint Credits Here without auto-mint
  await page.goto("about:blank");
  await page.goto(
    `${baseUrl}/#buy-claim=demo_inv_redir.SecretClaimRedirect123456`
  );
  expect(await page.evaluate(() => window.location.hash)).toBe("");
  await expect(page.locator("#payment-step-mint")).toBeVisible({
    timeout: 10_000,
  });
  await expect(page.locator("#payment-mint-redirect-note")).toBeVisible();
  await expect(page.locator("#payment-mint-btn")).toHaveText(
    "Mint Credits Here"
  );
  expect(mintCalls).toBe(0);

  const dlPromise = page.waitForEvent("download");
  await page.click("#payment-mint-btn");
  const dl = await dlPromise;
  expect(dl.suggestedFilename()).toBe("nulldrop-credits-2027-01.ndcredits");
  expect(mintCalls).toBe(1);
  await expect(page.locator("#payment-step-mint-done")).toBeVisible();
  await expect(page.locator("#payment-mint-done-title")).toContainText("5.0 GiB");
  await page.click("#payment-mint-done-close-btn");
  await expect(page.locator("#payment-modal")).toBeHidden();
  await expect(page.locator("#credits-balance-badge")).toHaveText(
    "5.0 GiB available"
  );

  await ctx.close();
});

test("v2.8.0 256 MiB GiB display, .ndcredits drag-and-drop, and opt-in browser passbook remember/forget", async ({
  browser,
}) => {
  const mkTok = (fill: number) =>
    `ndc1.2027-01.${Buffer.alloc(64, fill).toString("base64url")}.${Buffer.alloc(256, fill + 1).toString("base64url")}`;
  const fakeCert = `ndec1.${Buffer.from(JSON.stringify({ v: 1, kid: "2027-01" })).toString("base64url")}.${Buffer.alloc(64, 0x33).toString("base64url")}`;
  const tokens20 = Array.from({ length: 20 }, (_, i) => mkTok(i + 1));
  const passbook20 = [
    "# NullDrop Quota Credits",
    `# epoch_cert:2027-01:${fakeCert}`,
    ...tokens20,
    "",
  ].join("\n");

  const ctx = await browser.newContext({
    viewport: { width: 320, height: 568 },
    locale: "en-US",
  });
  const page = await ctx.newPage();

  await page.route("**/v1/capabilities", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          require_license: false,
          free_max_ttl_secs: 172800,
          licensed_max_ttl_secs: 7776000,
          max_drop_bytes: 104857600,
          max_total_bytes: 10737418240,
          max_batch_chunks: 16,
          payment_enabled: true,
          payment_url: "/buy",
          credits_enabled: true,
          credit_unit_bytes: 268435456,
          max_credits_per_drop: 800,
          credit_ttl_long_multiplier: 2,
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.goto(`${baseUrl}/`);
  await expect(page.locator("#credits-section")).toBeVisible();
  await expect(page.locator("#credits-remember-checkbox")).not.toBeChecked();

  // Default visit MUST write zero keys to localStorage (Rule 7)
  expect(await page.evaluate(() => window.localStorage.length)).toBe(0);

  // Drag-and-drop a .ndcredits file onto #drop-zone -> loads passbook (5.0 GiB), NEVER stages for upload
  await page.evaluate((text) => {
    const dt = new DataTransfer();
    dt.items.add(new File([text], "pack.ndcredits", { type: "text/plain" }));
    const dropZone = document.getElementById("drop-zone");
    dropZone?.dispatchEvent(
      new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt })
    );
  }, passbook20);

  await expect(page.locator("#credits-balance-badge")).toHaveText(
    "5.0 GiB available"
  );
  await expect(page.locator("#file-chip")).toBeHidden();
  await expect(page.locator("#send-btn")).toBeDisabled();
  // Still zero localStorage while unchecked
  expect(await page.evaluate(() => window.localStorage.length)).toBe(0);

  // Opt in -> stores ONLY "nulldrop_passbook_v1" and auto-loads after reload
  await page.check("#credits-remember-checkbox");
  const storedKeys = await page.evaluate(() => Object.keys(window.localStorage));
  expect(storedKeys).toEqual(["nulldrop_passbook_v1"]);

  await page.reload();
  await expect(page.locator("#credits-balance-badge")).toHaveText(
    "5.0 GiB available"
  );
  await expect(page.locator("#credits-remember-checkbox")).toBeChecked();

  // Zero horizontal overflow at 320x568 with simplified Send card
  const overflow320 = await page.evaluate(
    () => document.documentElement.scrollWidth > window.innerWidth
  );
  expect(overflow320).toBe(false);

  // Uncheck -> immediately deletes "nulldrop_passbook_v1"
  await page.uncheck("#credits-remember-checkbox");
  expect(await page.evaluate(() => window.localStorage.length)).toBe(0);

  await ctx.close();
});

test("v2.9.0 2-step Burn/Revoke wipes receipt DOM, deletes drop (404 on claim), and Status & Transparency modal renders cleanly at 320px", async ({
  browser,
}) => {
  const ctx = await browser.newContext({
    viewport: { width: 320, height: 568 },
    locale: "en-US",
  });
  const page = await ctx.newPage();

  await page.goto(`${baseUrl}/`);
  const samplePath = join(workDir, "v29-revoke-me.txt");
  writeFileSync(samplePath, "burn this drop right after upload");
  await page.setInputFiles("#file-input", samplePath);
  await page.click("#send-btn");
  await expect(page.locator("#upload-result")).toBeVisible({ timeout: 30_000 });

  const shareUrl = await page.locator("#share-url").inputValue();
  const dropIdMatch = /\/d\/([A-Za-z0-9_-]{22})#/.exec(shareUrl);
  expect(dropIdMatch).not.toBeNull();
  const dropId = dropIdMatch![1];

  // Desktop/headless Chromium has no navigator.share -> #share-url-btn stays hidden
  await expect(page.locator("#share-url-btn")).toBeHidden();

  // 1st click on #revoke-drop-btn enters confirm state without deleting
  await expect(page.locator("#revoke-drop-btn")).toBeVisible();
  await page.click("#revoke-drop-btn");
  await expect(page.locator("#revoke-drop-btn")).toContainText("Click again");

  // 2nd click sends DELETE /v1/drops/:id, wipes sensitive DOM, disables action buttons, shows notice
  const deletePromise = page.waitForResponse(
    (resp) =>
      resp.url().endsWith(`/v1/drops/${dropId}`) &&
      resp.request().method() === "DELETE"
  );
  await page.click("#revoke-drop-btn");
  const delResp = await deletePromise;
  expect(delResp.status()).toBe(200);

  await expect(page.locator("#receipt-revoked-notice")).toBeVisible();
  expect(await page.locator("#share-url").inputValue()).toBe("");
  expect(await page.locator("#share-url-split").textContent()).toBe("");
  expect(await page.locator("#qr-container").textContent()).toBe("");
  await expect(page.locator("#copy-url-btn")).toBeDisabled();
  await expect(page.locator("#revoke-drop-btn")).toBeDisabled();

  // Subsequent claim on relay MUST return 404
  const claimResp = await fetch(`${baseUrl}/v1/drops/${dropId}/claim`, {
    method: "POST",
  });
  expect(claimResp.status).toBe(404);

  // Open Status & Transparency modal (mocking active_epochs so fingerprint UI is exercised too)
  await page.route("**/v1/status", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: {
          version: "2.8.1",
          uptime_secs: 3665,
          credits_enabled: true,
          active_epochs: [
            {
              kid: "2027-01",
              spki_sha256: "a".repeat(64),
              expires_at: "2027-04-01T00:00:00Z",
            },
          ],
        },
        error: null,
        meta: {},
      }),
    });
  });

  await page.click("#status-transparency-btn");
  await expect(page.locator("#status-modal")).toBeVisible();
  await expect(page.locator("#status-modal-meta")).toContainText("v2.8.1");
  await expect(page.locator("#status-modal-epochs")).toContainText("2027-01");
  await expect(page.locator("#status-modal-epochs")).toContainText("a".repeat(64));

  const overflowStatus = await page.evaluate(
    () => document.documentElement.scrollWidth > window.innerWidth
  );
  expect(overflowStatus).toBe(false);

  await page.click("#status-modal-close");
  await expect(page.locator("#status-modal")).toBeHidden();

  await ctx.close();
});
