import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";

const __dirname = dirname(fileURLToPath(import.meta.url));
const webRoot = resolve(__dirname, "..", "..");

let tmpDir;
let urlMod;
let shaMod;
let apiMod;
let blindRsaMod;
let mainMod;
let cryptoMod;
let wasmPkgMod;
let i18nMod;
let enDict;
let huDict;
let allLocaleDicts;

before(async () => {
  tmpDir = mkdtempSync(join(tmpdir(), "nulldrop-web-unit-"));
  const urlOut = join(tmpDir, "url.mjs");
  const shaOut = join(tmpDir, "sha256.mjs");
  const apiOut = join(tmpDir, "api.mjs");
  const blindRsaOut = join(tmpDir, "blind_rsa.mjs");
  const mainOut = join(tmpDir, "main.mjs");
  const cryptoOut = join(tmpDir, "crypto.mjs");
  const i18nOut = join(tmpDir, "i18n.mjs");
  const enOut = join(tmpDir, "en.mjs");
  const huOut = join(tmpDir, "hu.mjs");

  await build({
    entryPoints: [resolve(webRoot, "src", "url.ts")],
    outfile: urlOut,
    bundle: true,
    format: "esm",
    target: "es2022",
  });

  await build({
    entryPoints: [resolve(webRoot, "src", "sha256.ts")],
    outfile: shaOut,
    bundle: true,
    format: "esm",
    target: "es2022",
  });

  await build({
    entryPoints: [resolve(webRoot, "src", "api.ts")],
    outfile: apiOut,
    bundle: true,
    format: "esm",
    target: "es2022",
  });

  await build({
    entryPoints: [resolve(webRoot, "src", "blind_rsa.ts")],
    outfile: blindRsaOut,
    bundle: true,
    format: "esm",
    target: "es2022",
  });

  await build({
    entryPoints: [resolve(webRoot, "src", "main.ts")],
    outfile: mainOut,
    bundle: true,
    format: "esm",
    target: "es2022",
    plugins: [
      {
        name: "stub-wasm-for-unit-tests",
        setup(b) {
          b.onResolve({ filter: /nulldrop_crypto\.js$/ }, () => ({
            path: "nulldrop_crypto_stub",
            namespace: "stub",
          }));
          b.onLoad({ filter: /.*/, namespace: "stub" }, () => ({
            contents:
              "export default async function(){}; export function generateFileKey(){return new Uint8Array(32)}; export function deriveStreamKey(){return new Uint8Array(32)}; export class StreamSealer{}; export class StreamSealerV2{}; export class StreamOpener{}; export class Sha256Stream{update(){} finalizeHex(){return ''} free(){}};",
            loader: "js",
          }));
        },
      },
    ],
  });

  await build({
    entryPoints: [resolve(webRoot, "src", "crypto.ts")],
    outfile: cryptoOut,
    bundle: true,
    format: "esm",
    target: "es2022",
  });

  await build({
    entryPoints: [resolve(webRoot, "src", "i18n", "index.ts")],
    outfile: i18nOut,
    bundle: true,
    format: "esm",
    target: "es2022",
  });

  await build({
    entryPoints: [resolve(webRoot, "src", "i18n", "en.ts")],
    outfile: enOut,
    bundle: true,
    format: "esm",
    target: "es2022",
  });

  await build({
    entryPoints: [resolve(webRoot, "src", "i18n", "hu.ts")],
    outfile: huOut,
    bundle: true,
    format: "esm",
    target: "es2022",
  });

  const extraLocales = ["zh", "hi", "es", "fr", "de"];
  const extraOuts = {};
  for (const loc of extraLocales) {
    const outPath = join(tmpDir, `${loc}.mjs`);
    await build({
      entryPoints: [resolve(webRoot, "src", "i18n", `${loc}.ts`)],
      outfile: outPath,
      bundle: true,
      format: "esm",
      target: "es2022",
    });
    extraOuts[loc] = outPath;
  }

  urlMod = await import(pathToFileURL(urlOut).href);
  shaMod = await import(pathToFileURL(shaOut).href);
  apiMod = await import(pathToFileURL(apiOut).href);
  blindRsaMod = await import(pathToFileURL(blindRsaOut).href);
  mainMod = await import(pathToFileURL(mainOut).href);
  cryptoMod = await import(pathToFileURL(cryptoOut).href);
  wasmPkgMod = await import(
    pathToFileURL(
      resolve(webRoot, "..", "crates", "crypto", "pkg", "nulldrop_crypto.js")
    ).href
  );
  const wasmBytes = readFileSync(
    resolve(
      webRoot,
      "..",
      "crates",
      "crypto",
      "pkg",
      "nulldrop_crypto_bg.wasm"
    )
  );
  wasmPkgMod.initSync({ module: wasmBytes });
  i18nMod = await import(pathToFileURL(i18nOut).href);
  enDict = (await import(pathToFileURL(enOut).href)).en;
  huDict = (await import(pathToFileURL(huOut).href)).hu;
  allLocaleDicts = { en: enDict, hu: huDict };
  for (const loc of extraLocales) {
    allLocaleDicts[loc] = (await import(pathToFileURL(extraOuts[loc]).href))[loc];
  }
});

after(() => {
  if (tmpDir) {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("URL fragment parsing and stripping", () => {
  it("parses valid /d/<id>#<base64url(32-byte DEK)>", () => {
    const key = new Uint8Array(32);
    for (let i = 0; i < 32; i++) key[i] = (i * 7 + 3) & 0xff;
    const frag = urlMod.base64UrlEncode(key);
    assert.equal(frag.length, 43);

    const parsed = urlMod.parseReceiveLocation(
      "/d/AAAAAAAAAAAAAAAAAAAAAA",
      `#${frag}`
    );
    assert.equal(parsed.ok, true);
    assert.equal(parsed.dropId, "AAAAAAAAAAAAAAAAAAAAAA");
    assert.equal(parsed.key.kind, "unprotected");
    assert.deepEqual(parsed.key.dek, key);
    assert.equal(parsed.filename, null);
  });

  it("round-trips filename in URL fragment and preserves extensions", () => {
    const key = new Uint8Array(32).fill(0x42);
    const sharePhoto = urlMod.buildShareUrl(
      "https://relay.example",
      "AAAAAAAAAAAAAAAAAAAAAA",
      key,
      "photo.png"
    );
    assert.ok(sharePhoto.includes("&n="));
    const parsedPhoto = urlMod.parseReceiveLocation(
      "/d/AAAAAAAAAAAAAAAAAAAAAA",
      `#${sharePhoto.split("#")[1]}`
    );
    assert.equal(parsedPhoto.ok, true);
    assert.equal(parsedPhoto.filename, "photo.png");

    const shareReport = urlMod.buildShareUrl(
      "https://relay.example",
      "AAAAAAAAAAAAAAAAAAAAAA",
      key,
      "report.final.pdf"
    );
    const parsedReport = urlMod.parseReceiveLocation(
      "/d/AAAAAAAAAAAAAAAAAAAAAA",
      `#${shareReport.split("#")[1]}`
    );
    assert.equal(parsedReport.ok, true);
    assert.equal(parsedReport.filename, "report.final.pdf");

    // Over 100-byte filename omits &n= completely
    const longName = "a".repeat(101) + ".png";
    const shareLong = urlMod.buildShareUrl(
      "https://relay.example",
      "AAAAAAAAAAAAAAAAAAAAAA",
      key,
      longName
    );
    assert.equal(shareLong.includes("&n="), false);
  });

  it("sanitizes malicious filenames and falls back on invalid/reserved names", () => {
    assert.equal(urlMod.sanitizeFilename("../../evil.png"), "evil.png");
    assert.equal(urlMod.sanitizeFilename("C:\\temp\\x.png"), "x.png");
    assert.equal(urlMod.sanitizeFilename("he\x00ll\x1fo\x7f.png"), "hello.png");
    assert.equal(urlMod.sanitizeFilename("  ..photo.png..  "), "photo.png");
    assert.equal(urlMod.sanitizeFilename("CON"), null);
    assert.equal(urlMod.sanitizeFilename("con.txt"), null);
    assert.equal(urlMod.sanitizeFilename("NUL.png"), null);
    assert.equal(urlMod.sanitizeFilename("COM1.pdf"), null);
    assert.equal(urlMod.sanitizeFilename("LPT9"), null);
    assert.equal(urlMod.sanitizeFilename(".."), null);
    assert.equal(urlMod.sanitizeFilename("   "), null);

    // Malicious &n= in fragment falls back to null (caller uses .bin fallback)
    const key = new Uint8Array(32).fill(0x11);
    const keyFrag = urlMod.base64UrlEncode(key);
    const evilEncoded = urlMod.base64UrlEncode(
      new TextEncoder().encode("CON.txt")
    );
    const parsed = urlMod.parseReceiveLocation(
      "/d/AAAAAAAAAAAAAAAAAAAAAA",
      `#${keyFrag}&n=${evilEncoded}`
    );
    assert.equal(parsed.ok, true);
    assert.equal(parsed.filename, null);
  });

  it("rejects missing, short, and malformed fragments", () => {
    const missing = urlMod.parseReceiveLocation("/d/AAAAAAAAAAAAAAAAAAAAAA", "");
    assert.equal(missing.ok, false);

    const short = urlMod.parseReceiveLocation(
      "/d/AAAAAAAAAAAAAAAAAAAAAA",
      "#AAAA"
    );
    assert.equal(short.ok, false);

    const badChars = urlMod.parseReceiveLocation(
      "/d/AAAAAAAAAAAAAAAAAAAAAA",
      `#${"+".repeat(43)}`
    );
    assert.equal(badChars.ok, false);

    const badPath = urlMod.parseReceiveLocation("/invalid", `#${"A".repeat(43)}`);
    assert.equal(badPath.ok, false);
  });

  it("buildApiUrl never emits a URL fragment", () => {
    const keyFrag = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmno01";
    const u1 = urlMod.buildApiUrl(
      `https://relay.example#${keyFrag}`,
      `/v1/drops/AAAAAAAAAAAAAAAAAAAAAA/claim#${keyFrag}`
    );
    assert.equal(u1.includes("#"), false);
    assert.equal(u1.includes(keyFrag), false);
    assert.equal(
      u1,
      "https://relay.example/v1/drops/AAAAAAAAAAAAAAAAAAAAAA/claim"
    );

    const u2 = urlMod.buildApiUrl(
      "http://127.0.0.1:8080/",
      "/v1/drops/AAAAAAAAAAAAAAAAAAAAAA/chunks/0?final=true#secret"
    );
    assert.equal(u2.includes("#"), false);
    assert.equal(u2.includes("secret"), false);
    assert.equal(
      u2,
      "http://127.0.0.1:8080/v1/drops/AAAAAAAAAAAAAAAAAAAAAA/chunks/0?final=true"
    );
  });

  it("shouldStripReceiveFragment identifies receive URLs carrying a hash", () => {
    assert.equal(
      urlMod.shouldStripReceiveFragment("/d/AAAAAAAAAAAAAAAAAAAAAA", "#secret"),
      true
    );
    assert.equal(
      urlMod.shouldStripReceiveFragment("/d/AAAAAAAAAAAAAAAAAAAAAA", ""),
      false
    );
    assert.equal(urlMod.shouldStripReceiveFragment("/", "#secret"), false);
    assert.equal(urlMod.shouldStripReceiveFragment("/", ""), false);
  });
});

describe("Pure-TS SHA-256 and PoW difficulty-16 vector", () => {
  it("matches NIST SHA-256 test vector for 'abc'", () => {
    const digest = shaMod.sha256(new TextEncoder().encode("abc"));
    const hex = Buffer.from(digest).toString("hex");
    assert.equal(
      hex,
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
  });

  it("verifies and solves a known difficulty-16 PoW vector matching the relay", () => {
    // Known verified difficulty-16 challenge + counter from Phase 02 relay live transcript
    const nonceHex =
      "7eb6b86ae828435b961ce8cd97085285e1e930f12d42665cdf95a620ae36d60f";
    const expectedCounter = 92187;
    const nonceBytes = shaMod.hexToBytes(nonceHex);

    assert.equal(shaMod.verifyPowDigest(nonceBytes, expectedCounter, 16), true);
    assert.equal(shaMod.verifyPowDigest(nonceBytes, expectedCounter - 1, 16), false);

    const solved = shaMod.solvePow(nonceHex, 16);
    assert.equal(solved, expectedCounter);
  });
});

describe("Design Contract static invariants (Paper Manifest)", () => {
  const html = readFileSync(resolve(webRoot, "src", "index.html"), "utf8");
  const css = readFileSync(resolve(webRoot, "src", "styles.css"), "utf8");
  const mainTs = readFileSync(resolve(webRoot, "src", "main.ts"), "utf8");

  it("preserves exact CSP meta tag with font-src 'self', Referrer-Policy, and favicon", () => {
    const expectedCsp =
      "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'";
    assert.ok(html.includes(`content="${expectedCsp}"`));
    assert.ok(html.includes('name="referrer" content="no-referrer"'));
    assert.ok(html.includes('href="/assets/favicon.svg"'));
    assert.equal(html.includes("<style"), false);
    assert.equal(html.includes("<canvas"), false);
  });

  it("includes all required DOM IDs, plain noun headings, split URL, status pixel, and A3 disclosure", () => {
    const requiredIds = [
      "file-input",
      "file-chip",
      "share-url",
      "share-url-split",
      "qr-container",
      "save-as",
      "claim-btn",
      "upload-progress",
      "upload-progress-fill",
      "upload-progress-label",
      "download-progress",
      "download-progress-fill",
      "download-progress-label",
      "drop-zone",
      "copy-url-btn",
      "copy-hash-btn",
      "upload-result",
      "upload-result-list",
      "download-qr-btn",
      "receive-title",
      "receive-subtitle",
      "receive-url-split",
      "result-success",
      "result-error",
      "result-error-title",
      "result-error-detail",
      "result-hash",
      "result-hash-row",
      "tab-send",
      "tab-receive",
      "omit-filename-checkbox",
    ];
    for (const id of requiredIds) {
      assert.ok(html.includes(`id="${id}"`), `Missing id="${id}" in index.html`);
    }
    assert.ok(html.includes('data-i18n="send.title">Send</h1>'));
    assert.ok(html.includes("global passive observer"));
    assert.ok(html.includes('class="form-row__label"') && html.includes('for="save-as"') && html.includes("Save as"));
  });

  it("includes self-hosted IBM Plex Sans + JetBrains Mono @font-face rules and paper manifest tokens in styles.css", () => {
    assert.ok(css.includes("/assets/fonts/IBMPlexSans-Regular.woff2"));
    assert.ok(css.includes("/assets/fonts/IBMPlexSans-SemiBold.woff2"));
    assert.ok(css.includes("/assets/fonts/JetBrainsMono.woff2"));
    assert.ok(css.includes("--bg: #F1F0EA"));
    assert.ok(css.includes("--accent: #BD2B24"));
    assert.ok(css.includes("prefers-color-scheme: dark"));
    assert.ok(css.includes("prefers-reduced-motion: reduce"));
  });

  it("preserves required function contracts in main.ts", () => {
    const requiredFns = [
      "bootstrap",
      "parseFragment",
      "sendFile",
      "receiveFile",
      "sanitizeFilename",
      "buildApiUrl",
      "showError",
      "showSuccess",
    ];
    for (const fn of requiredFns) {
      assert.ok(
        new RegExp(`\\b${fn}\\b`).test(mainTs),
        `Missing function contract ${fn} in main.ts`
      );
    }
  });
});

describe("Clearnet banner visibility (v1.4.0)", () => {
  it("hides on loopback and .onion hostnames, shows on clearnet hostnames", () => {
    const cases = [
      ["localhost", false],
      ["127.0.0.1", false],
      ["::1", false],
      ["[::1]", false],
      ["myrelay.example.com", true],
      ["192.168.1.10", true],
      [
        "abc123def456ghi789jkl012mno345pqr678stu901vwx234yz567890.onion",
        false,
      ],
      [
        "ABC123DEF456GHI789JKL012MNO345PQR678STU901VWX234YZ567890.ONION",
        false,
      ],
      ["onion", true],
      ["notonion.example.com", true],
    ];
    for (const [host, expected] of cases) {
      assert.equal(
        mainMod.shouldShowClearnetBanner(host),
        expected,
        `expected shouldShowClearnetBanner(${JSON.stringify(host)}) === ${expected}`
      );
    }
  });
});

describe("GB-scale API helpers (v1.5.0)", () => {
  it("parses X-Drop-Expires-At RFC3339 header and ignores invalid values", () => {
    const valid = "2026-12-25T12:00:00Z";
    assert.equal(
      apiMod.parseDropExpiresAtHeader(valid),
      Date.parse(valid)
    );
    assert.equal(apiMod.parseDropExpiresAtHeader(null), null);
    assert.equal(apiMod.parseDropExpiresAtHeader(""), null);
    assert.equal(apiMod.parseDropExpiresAtHeader("not-a-date"), null);
  });

  it("maps STORAGE_FULL and detailed DROP_TOO_LARGE messages cleanly", () => {
    const fullErr = new apiMod.RelayHttpError(
      507,
      "STORAGE_FULL",
      "relay storage full"
    );
    assert.ok(
      apiMod.mapErrorToUxMessage(fullErr, "send").includes("storage is full")
    );

    const tooLargeErr = new apiMod.RelayHttpError(
      413,
      "DROP_TOO_LARGE",
      "File too large (2000 > 1000 bytes). The relay limit is 1000. Ask the operator to raise NULLDROP_MAX_DROP_BYTES or use a different relay."
    );
    assert.ok(
      apiMod
        .mapErrorToUxMessage(tooLargeErr, "send")
        .includes("NULLDROP_MAX_DROP_BYTES")
    );
  });

  it("cancelling showSaveFilePicker (AbortError) does not claim drop, preserves keyBytes, hides error UI, and re-enables claimBtn", async () => {
    const makeEl = (initialHidden = false) => {
      const classes = new Set(initialHidden ? ["hidden"] : []);
      const listeners = new Map();
      return {
        disabled: false,
        hidden: false,
        value: "",
        textContent: "",
        style: { width: "" },
        classList: {
          add: (c) => classes.add(c),
          remove: (c) => classes.delete(c),
          contains: (c) => classes.has(c),
          toggle: (c, force) => {
            if (force) classes.add(c);
            else classes.delete(c);
          },
        },
        setAttribute: () => {},
        addEventListener: (ev, fn) => listeners.set(ev, fn),
        trigger: async (ev) => {
          const fn = listeners.get(ev);
          if (fn) await fn();
        },
      };
    };

    const elements = new Map([
      ["clearnet-banner", makeEl(false)],
      ["receive-view", makeEl(true)],
      ["tab-send", makeEl(false)],
      ["tab-receive", makeEl(false)],
      ["receive-controls", makeEl(false)],
      ["save-as", makeEl(false)],
      ["claim-btn", makeEl(false)],
      ["copy-hash-btn", makeEl(false)],
      ["result-hash", makeEl(false)],
      ["receive-warning", makeEl(true)],
      ["download-progress", makeEl(true)],
      ["download-progress-fill", makeEl(false)],
      ["download-progress-label", makeEl(false)],
      ["result-success", makeEl(true)],
      ["result-error", makeEl(true)],
      ["result-error-title", makeEl(false)],
      ["result-error-detail", makeEl(false)],
      ["unsupported-view", makeEl(true)],
    ]);

    const origWindow = globalThis.window;
    const origDocument = globalThis.document;
    const origLocation = globalThis.location;
    const origHistory = globalThis.history;
    const origWorker = globalThis.Worker;
    const origFetch = globalThis.fetch;
    const origNavigatorDesc = Object.getOwnPropertyDescriptor(
      globalThis,
      "navigator"
    );

    const key = new Uint8Array(32);
    for (let i = 0; i < 32; i++) key[i] = (i + 1) & 0xff;
    const keySnapshot = new Uint8Array(key);
    const keyFrag = urlMod.base64UrlEncode(key);

    let fetchCalled = false;
    Object.defineProperty(globalThis, "navigator", {
      value: { language: "en-US" },
      configurable: true,
    });
    globalThis.window = {
      showSaveFilePicker: async () => {
        throw new DOMException("aborted", "AbortError");
      },
    };
    globalThis.document = {
      getElementById: (id) => elements.get(id) ?? null,
    };
    globalThis.location = {
      origin: "http://127.0.0.1:8080",
      hostname: "127.0.0.1",
      pathname: "/d/AAAAAAAAAAAAAAAAAAAAAA",
      hash: `#${keyFrag}&n=${urlMod.encodeFilenameParam("photo.png")}`,
      assign: () => {},
    };
    globalThis.history = {
      replaceState: () => {
        globalThis.location.hash = "";
      },
    };
    globalThis.Worker = function MockWorker() {};
    globalThis.fetch = async () => {
      fetchCalled = true;
      throw new Error("fetch must not be called on AbortError");
    };

    try {
      // 1. Direct receiveFile check: claimDrop not called, keyBytes not zeroized, returns "cancelled"
      let claimCalled = false;
      const fakeClient = {
        claimDrop: async () => {
          claimCalled = true;
          throw new Error("claimDrop must not be called");
        },
      };
      const outcome = await mainMod.receiveFile(
        fakeClient,
        "AAAAAAAAAAAAAAAAAAAAAA",
        key,
        "photo.png"
      );
      assert.equal(outcome, "cancelled");
      assert.equal(claimCalled, false);
      assert.deepEqual(key, keySnapshot, "keyBytes must NOT be zeroized on AbortError");
      assert.equal(elements.get("result-error").classList.contains("hidden"), true);
      assert.equal(elements.get("download-progress").classList.contains("hidden"), true);

      // 2. Full initReceiveView click-handler check via bootstrap(): claimBtn & saveAs re-enabled
      mainMod.bootstrap();
      const claimBtn = elements.get("claim-btn");
      const saveAs = elements.get("save-as");
      await claimBtn.trigger("click");
      assert.equal(fetchCalled, false, "claimDrop HTTP request must not be sent");
      assert.equal(claimBtn.disabled, false, "claimBtn must be re-enabled after cancel");
      assert.equal(saveAs.disabled, false, "saveAs must be re-enabled after cancel");
      assert.equal(elements.get("result-error").classList.contains("hidden"), true);
      assert.equal(elements.get("download-progress").classList.contains("hidden"), true);
    } finally {
      globalThis.window = origWindow;
      globalThis.document = origDocument;
      globalThis.location = origLocation;
      globalThis.history = origHistory;
      globalThis.Worker = origWorker;
      globalThis.fetch = origFetch;
      if (origNavigatorDesc) {
        Object.defineProperty(globalThis, "navigator", origNavigatorDesc);
      } else {
        delete globalThis.navigator;
      }
    }
  });
});

describe("Send warning background options visibility (v1.6.0)", () => {
  it("shows background options on loopback and .onion, hides on remote clearnet hosts", () => {
    const cases = [
      ["localhost", true],
      ["127.0.0.1", true],
      ["::1", true],
      ["[::1]", true],
      [
        "abc123def456ghi789jkl012mno345pqr678stu901vwx234yz567890.onion",
        true,
      ],
      ["nulldrop.com", false],
      ["drop.example.org", false],
      ["192.168.1.10", false],
    ];
    for (const [host, expected] of cases) {
      assert.equal(
        mainMod.shouldShowBackgroundOptions(host),
        expected,
        `expected shouldShowBackgroundOptions(${JSON.stringify(host)}) === ${expected}`
      );
    }
  });
});

describe("Admin panel helpers (v1.8.0)", () => {
  it("formatAdminDropId returns first 16 hex chars", () => {
    const full = "0123456789abcdef".repeat(4);
    assert.equal(mainMod.formatAdminDropId(full), "0123456789abcdef");
    assert.equal(mainMod.formatAdminDropId("abcd"), "abcd");
  });

  it("formatUptime formats hours/minutes/seconds and days", () => {
    assert.equal(mainMod.formatUptime(0), "0h 0m 0s");
    assert.equal(mainMod.formatUptime(5025), "1h 23m 45s");
    assert.equal(mainMod.formatUptime(2 * 86400 + 5 * 3600 + 10 * 60), "2d 5h 10m");
  });
});

describe("Batch lost-ack retry gate (v1.6.5)", () => {
  it("sets retried=false on first-attempt 409 and retried=true after a transport retry", async () => {
    const origFetch = globalThis.fetch;
    const client = new apiMod.RelayClient("http://127.0.0.1:8080");
    const make409 = (code, expectedIndex, expiresAt) =>
      new Response(
        JSON.stringify({
          data: null,
          error: {
            code,
            message: "conflict",
            ...(expectedIndex !== undefined
              ? { expected_index: expectedIndex }
              : {}),
          },
          meta: {},
        }),
        {
          status: 409,
          headers: {
            "Content-Type": "application/json",
            ...(expiresAt ? { "X-Drop-Expires-At": expiresAt } : {}),
          },
        }
      );

    try {
      // 1. First-attempt 409 CHUNK_OUT_OF_ORDER -> retried === false
      globalThis.fetch = async () => make409("CHUNK_OUT_OF_ORDER", 4);
      await assert.rejects(
        () =>
          client.batchPutChunks(
            "AAAAAAAAAAAAAAAAAAAAAA",
            0,
            4,
            new Uint8Array([0, 0, 0, 1, 0xaa]),
            false
          ),
        (err) =>
          err instanceof apiMod.RelayHttpError &&
          err.status === 409 &&
          err.code === "CHUNK_OUT_OF_ORDER" &&
          err.expectedIndex === 4 &&
          err.retried === false
      );

      // 2. Transport error on attempt 0, then 409 CHUNK_OUT_OF_ORDER on attempt 1 -> retried === true
      let calls = 0;
      globalThis.fetch = async () => {
        calls++;
        if (calls === 1) {
          throw new TypeError("network reset");
        }
        return make409("CHUNK_OUT_OF_ORDER", 4);
      };
      await assert.rejects(
        () =>
          client.batchPutChunks(
            "AAAAAAAAAAAAAAAAAAAAAA",
            0,
            4,
            new Uint8Array([0, 0, 0, 1, 0xaa]),
            false
          ),
        (err) =>
          err instanceof apiMod.RelayHttpError &&
          err.status === 409 &&
          err.code === "CHUNK_OUT_OF_ORDER" &&
          err.expectedIndex === 4 &&
          err.retried === true
      );
      assert.equal(calls, 2);

      // 3. First-attempt 409 DROP_FINALIZED -> retried === false
      globalThis.fetch = async () =>
        make409("DROP_FINALIZED", undefined, "2026-12-26T00:00:00Z");
      await assert.rejects(
        () =>
          client.batchPutChunks(
            "AAAAAAAAAAAAAAAAAAAAAA",
            0,
            1,
            new Uint8Array([0, 0, 0, 1, 0xaa]),
            true
          ),
        (err) =>
          err instanceof apiMod.RelayHttpError &&
          err.status === 409 &&
          err.code === "DROP_FINALIZED" &&
          err.retried === false
      );
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe("License helpers and multi-day expiry display (v1.7.0)", () => {
  it("parse_license_payload_from_blob parses valid unverified blob and rejects malformed", () => {
    const payload = {
      v: 1,
      id: "AAAAAAAAAAAAAAAAAAAAAA",
      tier: "pro",
      max_ttl_secs: 7776000,
      max_drop_bytes: 26843545600,
      max_uses: 1,
      not_before: "2026-01-01T00:00:00Z",
      expires_at: "2027-01-01T00:00:00Z",
    };
    const payloadB64 = urlMod.base64UrlEncode(
      new TextEncoder().encode(JSON.stringify(payload))
    );
    const fakeSig = urlMod.base64UrlEncode(new Uint8Array(64).fill(0xab));
    const blob = `ndl1.${payloadB64}.${fakeSig}`;

    const parsed = mainMod.parseLicensePayloadUnverified(blob);
    assert.deepEqual(parsed, payload);

    assert.equal(mainMod.parseLicensePayloadUnverified("ndl2.a.b"), null);
    assert.equal(mainMod.parseLicensePayloadUnverified("not-a-blob"), null);
    assert.equal(
      mainMod.parseLicensePayloadUnverified(`ndl1.${payloadB64}=.${fakeSig}`),
      null
    );
  });

  it("format_expiry_multi_day formats > 48h as Xd Yh and <= 48h as Xh Ym", () => {
    const baseMs = Date.parse("2026-12-25T00:00:00Z");
    const ninetyDays = new Date(baseMs + 90 * 86_400 * 1000).toISOString();
    const res90 = mainMod.formatExpiryRelative(ninetyDays, baseMs);
    assert.equal(res90.text, "in 90d 0h");

    const thirtySixHours = new Date(baseMs + 36 * 3600 * 1000).toISOString();
    const res36 = mainMod.formatExpiryRelative(thirtySixHours, baseMs);
    assert.equal(res36.text, "in 36h 0m");
  });
});

describe("Password-protected fragment parsing (v1.9.0)", () => {
  it("parseFragmentKey_unprotected parses 43-char base64url DEK", () => {
    const dek = new Uint8Array(32).fill(0x5a);
    const b64 = urlMod.base64UrlEncode(dek);
    const parsed = urlMod.parseFragmentKey(b64);
    assert.equal(parsed.kind, "unprotected");
    assert.deepEqual(parsed.dek, dek);
  });

  it("parseFragmentKey_protected parses p1.<salt>.<wrapped>", () => {
    const salt = new Uint8Array(16).fill(0x11);
    const wrapped = new Uint8Array(48).fill(0x22);
    const url = urlMod.buildProtectedShareUrl(
      "https://relay.example",
      "AAAAAAAAAAAAAAAAAAAAAA",
      salt,
      wrapped,
      "secret.pdf"
    );
    const frag = url.split("#")[1];
    const parsedLoc = urlMod.parseReceiveLocation(
      "/d/AAAAAAAAAAAAAAAAAAAAAA",
      `#${frag}`
    );
    assert.equal(parsedLoc.ok, true);
    assert.equal(parsedLoc.key.kind, "protected");
    assert.deepEqual(parsedLoc.key.salt, salt);
    assert.deepEqual(parsedLoc.key.wrappedDek, wrapped);
    assert.equal(parsedLoc.filename, "secret.pdf");
  });

  it("parseFragmentKey_unknown_version throws on p2.", () => {
    assert.throws(
      () => urlMod.parseFragmentKey("p2.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
      /Unsupported link version/
    );
  });

  it("parseFragmentKey_malformed throws on bad p1. fragments", () => {
    const validSalt = urlMod.base64UrlEncode(new Uint8Array(16).fill(0x01));
    const validWrapped = urlMod.base64UrlEncode(new Uint8Array(48).fill(0x02));
    assert.throws(() => urlMod.parseFragmentKey("p1.only-two"));
    assert.throws(() =>
      urlMod.parseFragmentKey(`p1.${"!".repeat(22)}.${validWrapped}`)
    );
    assert.throws(() =>
      urlMod.parseFragmentKey(`p1.AAAA.${validWrapped}`)
    );
    assert.throws(() =>
      urlMod.parseFragmentKey(`p1.${validSalt}.AAAA`)
    );
    assert.throws(() =>
      urlMod.parseFragmentKey(`p1.${validSalt}.${validWrapped}.extra`)
    );
  });
});

describe("Web i18n (v1.10.0 / v2.5.0 7 languages)", () => {
  it("all 7 locale dicts (en/zh/hi/es/fr/de/hu) have identical key sets and non-empty values", () => {
    const enKeys = Object.keys(enDict).sort();
    for (const [loc, dict] of Object.entries(allLocaleDicts)) {
      assert.deepEqual(Object.keys(dict).sort(), enKeys, `key mismatch in ${loc}`);
      for (const [k, v] of Object.entries(dict)) {
        assert.equal(typeof v, "string", `${loc}.${k} must be string`);
        assert.ok(v.length > 0, `${loc}.${k} must not be empty`);
      }
    }
  });

  it("t_returns_english_by_default", () => {
    i18nMod.setLang("en");
    assert.equal(i18nMod.getLang(), "en");
    assert.equal(i18nMod.t("header.tab.send"), "Send");
    assert.equal(i18nMod.t("error.expired"), "This drop is no longer available.");
  });

  it("t_returns_hungarian_after_setlang_hu", () => {
    i18nMod.setLang("hu");
    assert.equal(i18nMod.getLang(), "hu");
    assert.equal(i18nMod.t("header.tab.send"), "Küldés");
    assert.equal(i18nMod.t("error.expired"), "Ez a drop már nem elérhető.");
    i18nMod.setLang("en");
  });

  it("t_substitutes_params", () => {
    i18nMod.setLang("en");
    assert.equal(
      i18nMod.t("error.rate_limited_secs", { seconds: 42 }),
      "Rate limited. Wait 42 seconds and try again."
    );
    i18nMod.setLang("hu");
    assert.equal(
      i18nMod.t("error.rate_limited_secs", { seconds: 42 }),
      "Túl sok kérés. Várj 42 másodpercet és próbáld újra."
    );
    i18nMod.setLang("en");
  });

  it("detectLang_returns_hu_for_hu_HU", () => {
    assert.equal(i18nMod.detectLang("hu-HU"), "hu");
    assert.equal(i18nMod.detectLang("hu"), "hu");
  });

  it("detectLang_supports_all_7_locales_and_falls_back_to_en", () => {
    assert.equal(i18nMod.detectLang("en-US"), "en");
    assert.equal(i18nMod.detectLang("zh-CN"), "zh");
    assert.equal(i18nMod.detectLang("zh-Hans"), "zh");
    assert.equal(i18nMod.detectLang("hi-IN"), "hi");
    assert.equal(i18nMod.detectLang("es-ES"), "es");
    assert.equal(i18nMod.detectLang("fr-FR"), "fr");
    assert.equal(i18nMod.detectLang("de-DE"), "de");
    assert.equal(i18nMod.detectLang("hu-HU"), "hu");
    assert.equal(i18nMod.detectLang("ja-JP"), "en");
    assert.equal(i18nMod.detectLang(""), "en");
  });

  it("hydrate_updates_text_placeholder_aria", () => {
    const textEl = { dataset: { i18n: "header.tab.send" }, textContent: "" };
    const phEl = {
      dataset: { i18nPlaceholder: "send.password.placeholder" },
      placeholder: "",
    };
    const ariaAttrs = {};
    const ariaEl = {
      dataset: { i18nAriaLabel: "header.language.toggle" },
      setAttribute(k, v) {
        ariaAttrs[k] = v;
      },
    };
    const fakeRoot = {
      querySelectorAll(sel) {
        if (sel === "[data-i18n]") return [textEl];
        if (sel === "[data-i18n-placeholder]") return [phEl];
        if (sel === "[data-i18n-aria-label]") return [ariaEl];
        return [];
      },
    };

    i18nMod.setLang("hu");
    i18nMod.hydrate(fakeRoot);
    assert.equal(textEl.textContent, "Küldés");
    assert.equal(phEl.placeholder, "Hagyd üresen jelszó nélküli linkhez");
    assert.equal(ariaAttrs["aria-label"], "Nyelv");
    i18nMod.setLang("en");
  });
});

describe("v1.11.0 multi-file selection and pause helpers", () => {
  const makeFakeFiles = (n) =>
    Array.from({ length: n }, (_, i) => ({ name: `file-${i + 1}.bin`, size: 128 }));

  it("caps selection at MAX_WEB_MULTI_FILES (20) when more files are provided", () => {
    assert.equal(mainMod.MAX_WEB_MULTI_FILES, 20);
    const res = mainMod.selectFilesWithRules(makeFakeFiles(25), false);
    assert.equal(res.files.length, 20);
    assert.equal(res.capped, true);
    assert.equal(res.licenseForcedSingle, false);
    assert.equal(res.files[0].name, "file-1.bin");
    assert.equal(res.files[19].name, "file-20.bin");
  });

  it("allows up to 20 files without capping when license is inactive", () => {
    const res = mainMod.selectFilesWithRules(makeFakeFiles(3), false);
    assert.equal(res.files.length, 3);
    assert.equal(res.capped, false);
    assert.equal(res.licenseForcedSingle, false);
  });

  it("allows multi-file bundle selection even when license is required or provided (v2.1.0)", () => {
    const res = mainMod.selectFilesWithRules(makeFakeFiles(3), true);
    assert.equal(res.files.length, 3);
    assert.equal(res.licenseForcedSingle, false);
    assert.equal(res.capped, false);

    const single = mainMod.selectFilesWithRules(makeFakeFiles(1), true);
    assert.equal(single.files.length, 1);
    assert.equal(single.licenseForcedSingle, false);
  });

  it("identifies pausable vs non-pausable upload errors", () => {
    assert.equal(
      apiMod.isPausableUploadError(new apiMod.RelayHttpError(0, "NETWORK_ERROR", "net")),
      true
    );
    assert.equal(
      apiMod.isPausableUploadError(new apiMod.RelayHttpError(503, "INTERNAL_ERROR", "503")),
      true
    );
    assert.equal(
      apiMod.isPausableUploadError(new apiMod.RelayHttpError(429, "RATE_LIMITED", "429")),
      true
    );
    assert.equal(
      apiMod.isPausableUploadError(new apiMod.RelayHttpError(413, "DROP_TOO_LARGE", "big")),
      false
    );
    assert.equal(
      apiMod.isPausableUploadError(new apiMod.RelayHttpError(403, "LICENSE_USED", "used")),
      false
    );
    assert.equal(
      apiMod.isPausableUploadError(new DOMException("Aborted", "AbortError")),
      false
    );
  });
});

describe("v1.14.0 text mode, diceware generator, and text preview", () => {
  it("EFF_LARGE_WORDLIST contains exactly 7776 words", () => {
    assert.equal(mainMod.EFF_LARGE_WORDLIST.length, 7776);
    assert.equal(mainMod.EFF_LARGE_WORDLIST[0], "abacus");
    assert.equal(mainMod.EFF_LARGE_WORDLIST[7775], "zoom");
  });

  it("generatePassphrase returns 4/5/6 hyphen-separated words with expected entropy bits", () => {
    for (const [count, expectedBits] of [
      [4, 52],
      [5, 65],
      [6, 78],
    ]) {
      const res = mainMod.generatePassphrase(count);
      const parts = res.passphrase.split("-");
      assert.equal(parts.length, count);
      for (const w of parts) {
        assert.ok(mainMod.EFF_LARGE_WORDLIST.includes(w), `word ${w} not in wordlist`);
      }
      assert.equal(res.entropyBits, expectedBits);
    }

    const p1 = mainMod.generatePassphrase(5).passphrase;
    const p2 = mainMod.generatePassphrase(5).passphrase;
    assert.notEqual(p1, p2);
  });

  it("decodeTextPreview accepts valid UTF-8 < 1 MiB and rejects invalid UTF-8 or >= 1 MiB", () => {
    const valid = new TextEncoder().encode("hello secret\nárvíztűrő");
    assert.equal(mainMod.decodeTextPreview(valid), "hello secret\nárvíztűrő");

    const invalidUtf8 = new Uint8Array([0xff, 0xfe, 0x00, 0x80]);
    assert.equal(mainMod.decodeTextPreview(invalidUtf8), null);

    const tooLarge = new Uint8Array(1024 * 1024);
    assert.equal(mainMod.decodeTextPreview(tooLarge), null);
  });

  it("buildTextModeFile uses custom name or defaults to note.txt", () => {
    const f1 = mainMod.buildTextModeFile("secret", "api.txt");
    assert.equal(f1.name, "api.txt");
    assert.equal(f1.size, 6);

    const f2 = mainMod.buildTextModeFile("secret", "   ");
    assert.equal(f2.name, "note.txt");
  });

  it("v2 metadata JSON builder and parser sanitize filenames and reject invalid JSON", () => {
    const json = mainMod.buildV2MetadataJson("report.pdf", "application/pdf");
    assert.deepEqual(JSON.parse(json), {
      filename: "report.pdf",
      mime: "application/pdf",
    });
    assert.equal(mainMod.parseV2MetadataFilename(json), "report.pdf");

    // Empty metadata when both omitted
    assert.equal(mainMod.buildV2MetadataJson(undefined, undefined), "");
    assert.equal(mainMod.parseV2MetadataFilename(""), null);
    assert.equal(mainMod.parseV2MetadataFilename(undefined), null);

    // Path traversal sanitized to basename
    assert.equal(
      mainMod.parseV2MetadataFilename('{"filename":"../../evil.png"}'),
      "evil.png"
    );

    // Windows reserved name rejected -> null
    assert.equal(
      mainMod.parseV2MetadataFilename('{"filename":"CON.txt"}'),
      null
    );

    // Invalid JSON throws
    assert.throws(() => mainMod.parseV2MetadataFilename("{not-json"));
  });

  it("v2 share URL builders omit &n= when filename is undefined", () => {
    const dek = new Uint8Array(32).fill(7);
    const salt = new Uint8Array(16).fill(8);
    const wrapped = new Uint8Array(48).fill(9);

    const plain = urlMod.buildShareUrl(
      "https://example.test",
      "AAAAAAAAAAAAAAAAAAAAAA",
      dek,
      undefined
    );
    assert.equal(plain.includes("&n="), false);

    const prot = urlMod.buildProtectedShareUrl(
      "https://example.test",
      "AAAAAAAAAAAAAAAAAAAAAA",
      salt,
      wrapped,
      undefined
    );
    assert.ok(prot.includes("#p1."));
    assert.equal(prot.includes("&n="), false);
  });

  it("mapErrorToUx maps header version mismatch to newer version update hint", () => {
    const ux = apiMod.mapErrorToUx(
      new Error("header version mismatch"),
      "receive"
    );
    assert.equal(ux.code, "version");
    assert.ok(ux.detail.toLowerCase().includes("update"));
  });
});

describe("v2.1.0 multi-file bundles", () => {
  it("serializes valid bundle metadata JSON with optional mime and 0-byte files", () => {
    const { metadataJson, manifest, totalSize } = mainMod.buildBundleMetadataJson(
      [
        { name: "report.pdf", size: 1024, type: "application/pdf" },
        { name: "empty.txt", size: 0, type: "" },
        { name: "notes.txt", size: 512, type: "text/plain" },
      ],
      false
    );
    assert.equal(totalSize, 1536);
    assert.deepEqual(JSON.parse(metadataJson), {
      kind: "bundle",
      files: [
        { name: "report.pdf", size: 1024, mime: "application/pdf" },
        { name: "empty.txt", size: 0 },
        { name: "notes.txt", size: 512, mime: "text/plain" },
      ],
    });
    assert.deepEqual(manifest, JSON.parse(metadataJson));
  });

  it("replaces real filenames with synthetic file-01.bin.. when omitFilename is true", () => {
    const { metadataJson, totalSize } = mainMod.buildBundleMetadataJson(
      [
        { name: "secret-a.pdf", size: 10, type: "application/pdf" },
        { name: "secret-b.txt", size: 20, type: "text/plain" },
      ],
      true
    );
    assert.equal(totalSize, 30);
    assert.equal(metadataJson.includes("secret-a"), false);
    assert.equal(metadataJson.includes("secret-b"), false);
    assert.deepEqual(JSON.parse(metadataJson), {
      kind: "bundle",
      files: [
        { name: "file-01.bin", size: 10 },
        { name: "file-02.bin", size: 20 },
      ],
    });
  });

  it("rejects case-insensitive duplicate filenames on send", () => {
    assert.throws(
      () =>
        mainMod.buildBundleMetadataJson([
          { name: "Report.pdf", size: 10 },
          { name: "report.pdf", size: 20 },
        ]),
      (err) => err.code === "duplicate_filename"
    );
  });

  it("rejects invalid/reserved filenames on send", () => {
    assert.throws(
      () =>
        mainMod.buildBundleMetadataJson([
          { name: "good.txt", size: 10 },
          { name: "CON.txt", size: 20 },
        ]),
      (err) => err.code === "invalid_filename"
    );
  });

  it("rejects bundle metadata exceeding 4096 UTF-8 bytes", () => {
    const manyFiles = Array.from({ length: 45 }, (_, i) => ({
      name: `${"a".repeat(85)}-${String(i).padStart(2, "0")}.txt`,
      size: 1,
      type: "application/octet-stream",
    }));
    assert.throws(
      () => mainMod.buildBundleMetadataJson(manyFiles),
      (err) =>
        err.code === "metadata_too_large" &&
        err.title.toLowerCase().includes("4 kib")
    );
  });

  it("parseV2Metadata validates valid bundle manifest and rejects traversal, duplicates, and size-sum mismatch", () => {
    const validJson = JSON.stringify({
      kind: "bundle",
      files: [
        { name: "a.txt", size: 5, mime: "text/plain" },
        { name: "zero.bin", size: 0 },
        { name: "b.bin", size: 7 },
      ],
    });
    const parsed = mainMod.parseV2Metadata(validJson, 12);
    assert.equal(parsed.kind, "bundle");
    assert.equal(parsed.manifest.files.length, 3);

    // Size-sum mismatch
    assert.throws(
      () => mainMod.parseV2Metadata(validJson, 13),
      (err) => err.code === "invalid_manifest"
    );

    // Missing declaredLen
    assert.throws(
      () => mainMod.parseV2Metadata(validJson, undefined),
      (err) => err.code === "invalid_manifest"
    );

    // Empty files array
    assert.throws(
      () => mainMod.parseV2Metadata(JSON.stringify({ kind: "bundle", files: [] }), 0),
      (err) => err.code === "invalid_manifest"
    );

    // Path traversal rejected strictly
    assert.throws(
      () =>
        mainMod.parseV2Metadata(
          JSON.stringify({
            kind: "bundle",
            files: [{ name: "../evil.txt", size: 5 }],
          }),
          5
        ),
      (err) => err.code === "invalid_manifest"
    );
    assert.throws(
      () =>
        mainMod.parseV2Metadata(
          JSON.stringify({
            kind: "bundle",
            files: [{ name: "sub/evil.txt", size: 5 }],
          }),
          5
        ),
      (err) => err.code === "invalid_manifest"
    );

    // Windows reserved name rejected
    assert.throws(
      () =>
        mainMod.parseV2Metadata(
          JSON.stringify({
            kind: "bundle",
            files: [{ name: "NUL.txt", size: 5 }],
          }),
          5
        ),
      (err) => err.code === "invalid_manifest"
    );

    // Case-insensitive duplicate rejected
    assert.throws(
      () =>
        mainMod.parseV2Metadata(
          JSON.stringify({
            kind: "bundle",
            files: [
              { name: "Dup.txt", size: 2 },
              { name: "dup.txt", size: 3 },
            ],
          }),
          5
        ),
      (err) => err.code === "invalid_manifest"
    );
  });

  it("sliceBundleBlobs slices decrypted chunks into per-file Blobs including 0-byte files and forces application/octet-stream", async () => {
    const manifest = {
      kind: "bundle",
      files: [
        { name: "first.txt", size: 5, mime: "text/html" },
        { name: "empty.bin", size: 0 },
        { name: "second.txt", size: 6, mime: "text/plain" },
      ],
    };
    const chunkA = new TextEncoder().encode("hell");
    const chunkB = new TextEncoder().encode("oWORLD!");
    const blobs = mainMod.sliceBundleBlobs([chunkA, chunkB], manifest);
    assert.equal(blobs.length, 3);
    assert.equal(blobs[0].blob.type, "application/octet-stream");
    assert.equal(blobs[1].blob.type, "application/octet-stream");
    assert.equal(blobs[2].blob.type, "application/octet-stream");
    assert.equal(await blobs[0].blob.text(), "hello");
    assert.equal(blobs[1].blob.size, 0);
    assert.equal(await blobs[2].blob.text(), "WORLD!");

    // Rejects total length mismatch
    assert.throws(
      () => mainMod.sliceBundleBlobs([chunkA], manifest),
      (err) => err.code === "invalid_manifest"
    );
  });

  it("readConcatSlice reads across multiple File boundaries and 0-byte files", async () => {
    const f1 = new File(["abc"], "a.txt");
    const f2 = new File([], "empty.txt");
    const f3 = new File(["defgh"], "b.txt");
    const slice = await mainMod.readConcatSlice([f1, f2, f3], 1, 5);
    assert.equal(new TextDecoder().decode(slice), "bcdef");
  });
});

describe("v2.2.0 hybrid WebCrypto AES-GCM engine", () => {
  const HEADER_LEN = 40;
  const FRAME_MAX = 65536 + 16;

  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function splitWireStreamToFrames(wireBytes) {
    const preamble = wireBytes.subarray(0, HEADER_LEN);
    const body = wireBytes.subarray(HEADER_LEN);
    const frames = [];
    for (let off = 0; off < body.length; off += FRAME_MAX) {
      frames.push(body.subarray(off, Math.min(off + FRAME_MAX, body.length)));
    }
    const finalFlags = frames.map((_, i) => i + 1 === frames.length);
    return { preamble, frames, finalFlags };
  }

  function concatArrays(parts) {
    const total = parts.reduce((acc, p) => acc + p.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
      out.set(p, off);
      off += p.length;
    }
    return out;
  }

  function patternBytes(len) {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      out[i] = (i * 31 + 7) & 0xff;
    }
    return out;
  }

  const wasmBindings = () => ({
    deriveStreamKey: wasmPkgMod.deriveStreamKey,
    StreamSealer: wasmPkgMod.StreamSealer,
    StreamSealerV2: wasmPkgMod.StreamSealerV2,
    StreamOpener: wasmPkgMod.StreamOpener,
  });

  it("decrypts all 8 KAT vectors (v01..v08) byte-for-byte via WebCrypto AsyncStreamOpener", async () => {
    assert.equal(cryptoMod.isWebCryptoAesGcmAvailable(), true);
    const vectorsDir = resolve(webRoot, "..", "tests", "vectors");
    const names = [
      "v01_empty",
      "v02_hello",
      "v03_boundary_65536",
      "v04_multi_131073",
      "v05_empty_v2",
      "v06_hello_v2",
      "v07_boundary_65536_v2",
      "v08_multi_131073_v2",
    ];

    for (const name of names) {
      const meta = JSON.parse(
        readFileSync(join(vectorsDir, `${name}.json`), "utf8")
      );
      const expectedInput = new Uint8Array(
        readFileSync(join(vectorsDir, `${name}.input.bin`))
      );
      const wireBytes = new Uint8Array(
        readFileSync(join(vectorsDir, `${name}.expected.bin`))
      );
      const key = hexToBytes(meta.key_hex);
      const { preamble, frames, finalFlags } = splitWireStreamToFrames(wireBytes);

      const opener = await cryptoMod.AsyncStreamOpener.create(key, preamble, {
        wasm: wasmBindings(),
      });
      try {
        assert.equal(opener.usingWebCrypto(), true, `${name} must use WebCrypto`);
        const parts = await opener.openBatch(0, frames, finalFlags);
        assert.equal(opener.isDone(), true, `${name} opener done`);
        const expectedVersion = meta.version ?? 1;
        assert.equal(opener.wireVersion(), expectedVersion, `${name} wireVersion`);
        assert.equal(opener.declaredLen(), meta.original_len, `${name} declaredLen`);
        if (expectedVersion === 2) {
          assert.equal(
            opener.metadataJson(),
            meta.metadata_json ?? "",
            `${name} metadataJson`
          );
        }
        const actual = concatArrays(parts);
        assert.deepEqual(actual, expectedInput, `${name} plaintext mismatch`);
      } finally {
        opener.free();
      }
    }
  });

  it("cross-interoperates WebCrypto seal <-> WASM open and WASM seal <-> WebCrypto open (v1, v2, v2 bundle)", async () => {
    const key = wasmPkgMod.generateFileKey();
    const cases = [
      { label: "v1", version: 1, meta: "", payload: patternBytes(150_000) },
      {
        label: "v2-single",
        version: 2,
        meta: JSON.stringify({ filename: "doc.pdf", mime: "application/pdf" }),
        payload: patternBytes(150_000),
      },
      {
        label: "v2-bundle",
        version: 2,
        meta: JSON.stringify({
          kind: "bundle",
          files: [
            { name: "a.bin", size: 70_000 },
            { name: "empty.txt", size: 0 },
            { name: "b.bin", size: 80_000 },
          ],
        }),
        payload: patternBytes(150_000),
      },
    ];

    for (const c of cases) {
      // Direction A: WebCrypto seal -> WASM open (forceWasm: true)
      const sealerWc =
        c.version === 1
          ? await cryptoMod.AsyncStreamSealer.createV1(key, c.payload.length, {
              wasm: wasmBindings(),
            })
          : await cryptoMod.AsyncStreamSealer.createV2(
              key,
              c.payload.length,
              c.meta,
              { wasm: wasmBindings() }
            );
      let wireChunksWc;
      try {
        assert.equal(sealerWc.usingWebCrypto(), true);
        let offset = 0;
        const res = await sealerWc.sealBatchFromReader(64, async (need) => {
          const slice = c.payload.slice(offset, offset + need);
          offset += need;
          return slice;
        });
        assert.equal(offset, c.payload.length);
        assert.equal(res.isFinal, true);
        assert.equal(sealerWc.isDone(), true);
        wireChunksWc = res.chunks;
      } finally {
        sealerWc.free();
      }

      const preambleA = wireChunksWc[0].subarray(0, HEADER_LEN);
      const framesA = wireChunksWc.map((ch, idx) =>
        idx === 0 ? ch.subarray(HEADER_LEN) : ch
      );
      const flagsA = framesA.map((_, i) => i + 1 === framesA.length);
      const openerWasm = await cryptoMod.AsyncStreamOpener.create(
        key,
        preambleA,
        { forceWasm: true, wasm: wasmBindings() }
      );
      try {
        assert.equal(openerWasm.usingWebCrypto(), false);
        const pts = await openerWasm.openBatch(0, framesA, flagsA);
        assert.equal(openerWasm.isDone(), true);
        if (c.version === 2) {
          assert.equal(openerWasm.metadataJson(), c.meta);
        }
        assert.deepEqual(
          concatArrays(pts),
          c.payload,
          `${c.label}: WebCrypto->WASM mismatch`
        );
      } finally {
        openerWasm.free();
      }

      // Direction B: WASM seal (forceWasm: true) -> WebCrypto open
      const sealerWasm =
        c.version === 1
          ? await cryptoMod.AsyncStreamSealer.createV1(key, c.payload.length, {
              forceWasm: true,
              wasm: wasmBindings(),
            })
          : await cryptoMod.AsyncStreamSealer.createV2(
              key,
              c.payload.length,
              c.meta,
              { forceWasm: true, wasm: wasmBindings() }
            );
      let wireChunksWasm;
      try {
        assert.equal(sealerWasm.usingWebCrypto(), false);
        let offset = 0;
        const res = await sealerWasm.sealBatchFromReader(64, async (need) => {
          const slice = c.payload.slice(offset, offset + need);
          offset += need;
          return slice;
        });
        wireChunksWasm = res.chunks;
      } finally {
        sealerWasm.free();
      }

      const preambleB = wireChunksWasm[0].subarray(0, HEADER_LEN);
      const framesB = wireChunksWasm.map((ch, idx) =>
        idx === 0 ? ch.subarray(HEADER_LEN) : ch
      );
      const flagsB = framesB.map((_, i) => i + 1 === framesB.length);
      const openerWc = await cryptoMod.AsyncStreamOpener.create(
        key,
        preambleB,
        { wasm: wasmBindings() }
      );
      try {
        assert.equal(openerWc.usingWebCrypto(), true);
        const pts = await openerWc.openBatch(0, framesB, flagsB);
        assert.equal(openerWc.isDone(), true);
        if (c.version === 2) {
          assert.equal(openerWc.metadataJson(), c.meta);
        }
        assert.deepEqual(
          concatArrays(pts),
          c.payload,
          `${c.label}: WASM->WebCrypto mismatch`
        );
      } finally {
        openerWc.free();
      }
    }
  });

  it("rejects tampered ciphertext, poisons opener, and rejects reorder/duplicate/truncation", async () => {
    const key = wasmPkgMod.generateFileKey();
    const payload = patternBytes(150_000); // 3 chunks
    const sealer = await cryptoMod.AsyncStreamSealer.createV2(
      key,
      payload.length,
      JSON.stringify({ filename: "neg.bin" }),
      { wasm: wasmBindings() }
    );
    let wireChunks;
    try {
      let off = 0;
      const res = await sealer.sealBatchFromReader(64, async (need) => {
        const s = payload.slice(off, off + need);
        off += need;
        return s;
      });
      wireChunks = res.chunks;
    } finally {
      sealer.free();
    }
    assert.ok(wireChunks.length >= 3);

    const preamble = wireChunks[0].subarray(0, HEADER_LEN);
    const frame0 = wireChunks[0].subarray(HEADER_LEN);
    const frame1 = wireChunks[1];
    const frame2 = wireChunks[2];

    // 1. Tampered ciphertext -> ChunkAuth + poisoned opener rejects valid next call
    const badFrame0 = new Uint8Array(frame0);
    badFrame0[badFrame0.length - 1] ^= 0x01;
    const openerTamper = await cryptoMod.AsyncStreamOpener.create(
      key,
      preamble,
      { wasm: wasmBindings() }
    );
    try {
      await assert.rejects(
        () => openerTamper.openChunk(0, badFrame0, false),
        /chunk authentication failed/
      );
      // Poisoned: even valid frame0 MUST now fail!
      await assert.rejects(
        () => openerTamper.openChunk(0, frame0, false),
        /chunk authentication failed/
      );
    } finally {
      openerTamper.free();
    }

    // 2. Reordered chunks (frame1 at index 0) -> rejected
    const openerReorder = await cryptoMod.AsyncStreamOpener.create(
      key,
      preamble,
      { wasm: wasmBindings() }
    );
    try {
      await assert.rejects(
        () =>
          openerReorder.openBatch(0, [frame1, frame0, frame2], [false, false, true]),
        /chunk authentication failed/
      );
    } finally {
      openerReorder.free();
    }

    // 3. Duplicated chunk (frame0 at index 0 and 1) -> rejected
    const openerDup = await cryptoMod.AsyncStreamOpener.create(key, preamble, {
      wasm: wasmBindings(),
    });
    try {
      await assert.rejects(
        () =>
          openerDup.openBatch(0, [frame0, frame0, frame2], [false, false, true]),
        /chunk authentication failed/
      );
    } finally {
      openerDup.free();
    }

    // 4. Truncated stream (marking non-final frame1 as final) -> rejected
    const openerTrunc = await cryptoMod.AsyncStreamOpener.create(
      key,
      preamble,
      { wasm: wasmBindings() }
    );
    try {
      await assert.rejects(
        () => openerTrunc.openBatch(0, [frame0, frame1], [false, true]),
        /chunk authentication failed/
      );
    } finally {
      openerTrunc.free();
    }
  });

  it("forceWasm fallback round-trips v1, v2, and v2 bundle identically", async () => {
    const key = wasmPkgMod.generateFileKey();
    const payload = patternBytes(70_000);
    const meta = JSON.stringify({
      kind: "bundle",
      files: [
        { name: "x.txt", size: 30_000 },
        { name: "y.txt", size: 40_000 },
      ],
    });

    const sealer = await cryptoMod.AsyncStreamSealer.createV2(
      key,
      payload.length,
      meta,
      { forceWasm: true, wasm: wasmBindings() }
    );
    let chunks;
    try {
      assert.equal(sealer.usingWebCrypto(), false);
      let off = 0;
      chunks = (
        await sealer.sealBatchFromReader(64, async (need) => {
          const s = payload.slice(off, off + need);
          off += need;
          return s;
        })
      ).chunks;
    } finally {
      sealer.free();
    }

    const opener = await cryptoMod.AsyncStreamOpener.create(
      key,
      chunks[0].subarray(0, HEADER_LEN),
      { forceWasm: true, wasm: wasmBindings() }
    );
    try {
      assert.equal(opener.usingWebCrypto(), false);
      const frames = chunks.map((c, i) => (i === 0 ? c.subarray(HEADER_LEN) : c));
      const flags = frames.map((_, i) => i + 1 === frames.length);
      const pts = await opener.openBatch(0, frames, flags);
      assert.equal(opener.isDone(), true);
      assert.equal(opener.metadataJson(), meta);
      assert.deepEqual(concatArrays(pts), payload);
    } finally {
      opener.free();
    }
  });

  it("falls back to WASM cleanly when crypto.subtle.importKey throws and hasRequiredCapabilities allows plain HTTP without crypto.subtle", async () => {
    const key = wasmPkgMod.generateFileKey();
    const payload = patternBytes(10_000);
    const meta = JSON.stringify({ filename: "fallback.bin" });

    // Simulate crypto.subtle.importKey throwing (e.g. restricted environment)
    const origImportKey = globalThis.crypto.subtle.importKey;
    globalThis.crypto.subtle.importKey = async () => {
      throw new DOMException("NotSupportedError", "NotSupportedError");
    };
    try {
      const sealer = await cryptoMod.AsyncStreamSealer.createV2(
        key,
        payload.length,
        meta,
        { wasm: wasmBindings() }
      );
      let chunks;
      try {
        assert.equal(sealer.usingWebCrypto(), false);
        let off = 0;
        chunks = (
          await sealer.sealBatchFromReader(64, async (need) => {
            const s = payload.slice(off, off + need);
            off += need;
            return s;
          })
        ).chunks;
      } finally {
        sealer.free();
      }

      const opener = await cryptoMod.AsyncStreamOpener.create(
        key,
        chunks[0].subarray(0, HEADER_LEN),
        { wasm: wasmBindings() }
      );
      try {
        assert.equal(opener.usingWebCrypto(), false);
        const frames = chunks.map((c, i) =>
          i === 0 ? c.subarray(HEADER_LEN) : c
        );
        const flags = frames.map((_, i) => i + 1 === frames.length);
        const pts = await opener.openBatch(0, frames, flags);
        assert.equal(opener.isDone(), true);
        assert.equal(opener.metadataJson(), meta);
        assert.deepEqual(concatArrays(pts), payload);
      } finally {
        opener.free();
      }
    } finally {
      globalThis.crypto.subtle.importKey = origImportKey;
    }

    // Verify hasRequiredCapabilities() does not require crypto.subtle (plain HTTP LAN)
    const origWorker = globalThis.Worker;
    const origCryptoDesc = Object.getOwnPropertyDescriptor(globalThis, "crypto");
    try {
      globalThis.Worker = function DummyWorker() {};
      Object.defineProperty(globalThis, "crypto", {
        value: { getRandomValues: (arr) => arr },
        configurable: true,
      });
      assert.equal(mainMod.hasRequiredCapabilities(), true);
    } finally {
      globalThis.Worker = origWorker;
      if (origCryptoDesc) {
        Object.defineProperty(globalThis, "crypto", origCryptoDesc);
      }
    }
  });

  it("mid-batch decrypt failure in openBatch rejects and permanently poisons opener", async () => {
    const key = wasmPkgMod.generateFileKey();
    const payload = patternBytes(150_000); // 3 chunks
    const sealer = await cryptoMod.AsyncStreamSealer.createV2(
      key,
      payload.length,
      JSON.stringify({ filename: "midbatch.bin" }),
      { wasm: wasmBindings() }
    );
    let wireChunks;
    try {
      let off = 0;
      wireChunks = (
        await sealer.sealBatchFromReader(64, async (need) => {
          const s = payload.slice(off, off + need);
          off += need;
          return s;
        })
      ).chunks;
    } finally {
      sealer.free();
    }

    const preamble = wireChunks[0].subarray(0, HEADER_LEN);
    const frame0 = wireChunks[0].subarray(HEADER_LEN);
    const badFrame1 = new Uint8Array(wireChunks[1]);
    badFrame1[0] ^= 0xff;
    const frame2 = wireChunks[2];

    const opener = await cryptoMod.AsyncStreamOpener.create(key, preamble, {
      wasm: wasmBindings(),
    });
    try {
      await assert.rejects(
        () => opener.openBatch(0, [frame0, badFrame1, frame2], [false, false, true]),
        /chunk authentication failed/
      );
      // Poisoned: valid frame0 alone must now fail
      await assert.rejects(
        () => opener.openChunk(0, frame0, false),
        /chunk authentication failed/
      );
    } finally {
      opener.free();
    }
  });
});

describe("Phase 21 Wave 21A Web Hardening (M-7, M-10, M-12, L-13)", () => {
  it("M-7: sanitizeFilename strips Unicode bidi/C1 controls and rejects trailing-space Windows reserved stems", () => {
    assert.equal(
      urlMod.sanitizeFilename("report\u202Efdp.exe"),
      "reportfdp.exe"
    );
    assert.equal(
      urlMod.sanitizeFilename("hello\u0085\u009Bworld.txt"),
      "helloworld.txt"
    );
    assert.equal(
      urlMod.sanitizeFilename("a\u061C\u200E\u200F\u2066\u2069b.pdf"),
      "ab.pdf"
    );
    assert.equal(urlMod.sanitizeFilename("CON .txt"), null);
    assert.equal(urlMod.sanitizeFilename("nul   .pdf"), null);
    assert.equal(urlMod.sanitizeFilename("lpt1\t.bin"), null);
  });

  it("M-10: solvePow rejects negative, non-integer, NaN, and >28 difficulties", () => {
    const nonce = "00".repeat(32);
    assert.equal(shaMod.isValidPowDifficulty(0), true);
    assert.equal(shaMod.isValidPowDifficulty(28), true);
    assert.equal(shaMod.isValidPowDifficulty(-1), false);
    assert.equal(shaMod.isValidPowDifficulty(29), false);
    assert.equal(shaMod.isValidPowDifficulty(16.5), false);
    assert.equal(shaMod.isValidPowDifficulty(Number.NaN), false);
    assert.equal(shaMod.isValidPowDifficulty(Number.POSITIVE_INFINITY), false);

    assert.throws(() => shaMod.solvePow(nonce, -1), /invalid PoW difficulty/);
    assert.throws(() => shaMod.solvePow(nonce, 29), /invalid PoW difficulty/);
    assert.throws(() => shaMod.solvePow(nonce, 1.5), /invalid PoW difficulty/);
    assert.throws(() => shaMod.solvePow(nonce, Number.NaN), /invalid PoW difficulty/);
  });

  it("M-12 & L-13: no window.prompt in main.ts, inline password token input present, and v2 metadata labels updated", () => {
    const mainTs = readFileSync(resolve(webRoot, "src", "main.ts"), "utf8");
    const html = readFileSync(resolve(webRoot, "src", "index.html"), "utf8");
    assert.equal(mainTs.includes("window.prompt"), false);
    assert.ok(html.includes('id="admin-token-input"'));
    assert.ok(html.includes('type="password"'));
    assert.ok(html.includes('id="admin-lock-btn"'));
    assert.equal(html.includes("shown to receiver in the link"), false);
    assert.equal(html.includes("Omit filename from link"), false);
    assert.equal(
      Object.keys(enDict).sort().join(","),
      Object.keys(huDict).sort().join(",")
    );
  });
});

describe("Phase 22 Web UX Polish helpers (v2.4.0)", () => {
  it("buildCliReceiveCommand uses strict POSIX single-quote escaping and never embeds passwords", () => {
    const standard = "https://nulldrop.com/d/abc123#KeyWith_Hash&n=foo";
    assert.equal(
      mainMod.buildCliReceiveCommand(standard),
      "nulldrop receive 'https://nulldrop.com/d/abc123#KeyWith_Hash&n=foo'"
    );

    const shellChars =
      "https://drop.example/d/id#k$(whoami)`id`'single'&foo;rm -rf /";
    const cmd = mainMod.buildCliReceiveCommand(shellChars);
    assert.equal(
      cmd,
      "nulldrop receive 'https://drop.example/d/id#k$(whoami)`id`'\\''single'\\''&foo;rm -rf /'"
    );
    assert.equal(cmd.includes("--password"), false);

    // Control characters, newlines, ANSI ESC bracketed-paste sequences, and Unicode line separators are stripped
    const controlInjection =
      "https://drop.example/d/id#k\r\n\x1b[201~evil\u2028\u2029\x00\x7f\u009b";
    const sanitizedCmd = mainMod.buildCliReceiveCommand(controlInjection);
    assert.equal(
      sanitizedCmd,
      "nulldrop receive 'https://drop.example/d/id#k[201~evil'"
    );
    assert.equal(/[\u0000-\u001F\u007F-\u009F\u2028\u2029]/.test(sanitizedCmd), false);
  });

  it("formatEta formats sub-second, seconds, minutes, hours, and rejects invalid inputs", () => {
    assert.equal(mainMod.formatEta(-5), "");
    assert.equal(mainMod.formatEta(Number.NaN), "");
    assert.equal(mainMod.formatEta(Number.POSITIVE_INFINITY), "");
    assert.equal(mainMod.formatEta(0), "<1s left");
    assert.equal(mainMod.formatEta(0.4), "<1s left");
    assert.equal(mainMod.formatEta(12.2), "~12s left");
    assert.equal(mainMod.formatEta(60), "~1m left");
    assert.equal(mainMod.formatEta(125), "~2m 5s left");
    assert.equal(mainMod.formatEta(3600), "~1h left");
    assert.equal(mainMod.formatEta(3660), "~1h 1m left");
  });

  it("createThroughputTracker computes pause-aware delta speed and ETA after 0.5s", () => {
    const MB = 1024 * 1024;
    let fakeNow = 10_000;
    const tracker = mainMod.createThroughputTracker(50 * MB, () => fakeNow);

    // Before 0.5s warm-up: shows bytes and percentage without spurious post-resume spike
    fakeNow = 10_200;
    const early = tracker.format(52 * MB, 100 * MB);
    assert.equal(early, "52.00 MB / 100.00 MB (52%)");

    // At +1.0s with 55 MB total (delta = 5 MB in 1s => 5.0 MB/s, remaining 45 MB => ~9s left)
    fakeNow = 11_000;
    const resumed = tracker.format(55 * MB, 100 * MB);
    assert.equal(resumed, "55.00 MB / 100.00 MB (55%, 5.0 MB/s, ~9s left)");

    // At completion (100 MB): omits ETA
    fakeNow = 12_000;
    const done = tracker.format(100 * MB, 100 * MB, true);
    assert.equal(done, "100.00 MB / 100.00 MB (100%, 25.0 MB/s)");
  });
});

describe("Integrated payments & license vending helpers (v2.6.0)", () => {
  it("parseBuyClaimFragment parses valid #buy-claim= and rejects malformed", () => {
    const valid = mainMod.parseBuyClaimFragment(
      "#buy-claim=demo_inv123.AbCdEfGhIjKlMnOpQrStUvWx"
    );
    assert.deepEqual(valid, {
      invoiceId: "demo_inv123",
      claimSecret: "AbCdEfGhIjKlMnOpQrStUvWx",
    });

    assert.equal(mainMod.parseBuyClaimFragment(""), null);
    assert.equal(mainMod.parseBuyClaimFragment("#not-a-claim"), null);
    assert.equal(mainMod.parseBuyClaimFragment("#buy-claim=onlyone"), null);
    assert.equal(mainMod.parseBuyClaimFragment("#buy-claim=id.short"), null);
    assert.equal(
      mainMod.parseBuyClaimFragment("#buy-claim=id.a.b.extra_secret_123456"),
      null
    );
    assert.equal(
      mainMod.parseBuyClaimFragment("#buy-claim=bad/id.AbCdEfGhIjKlMnOpQrStUvWx"),
      null
    );
  });

  it("estimateV2WireBytes matches exact PURB v2 wire sizes for 100 MiB and 5/25/50/100 GiB", () => {
    const MIB = 1024 * 1024;
    const GIB = 1024 * 1024 * 1024;
    const wire100MiB = mainMod.estimateV2WireBytes(100 * MIB);
    assert.equal(wire100MiB, 105_381_888);
    assert.ok(wire100MiB > 100 * MIB);
    assert.equal(mainMod.estimateV2WireBytes(5 * GIB), 5_402_263_552);
    assert.equal(mainMod.estimateV2WireBytes(25 * GIB), 26_977_763_328);
    assert.equal(mainMod.estimateV2WireBytes(50 * GIB), 53_955_526_656);
    assert.equal(mainMod.estimateV2WireBytes(100 * GIB), 107_911_053_312);
  });

  it("recommendTierForSize picks smallest fitting tier using v2 PURB wire size", () => {
    const GIB = 1024 ** 3;
    const tiers = [
      { id: "pro", label: "Pro", price_cents: 300, currency: "EUR", max_drop_bytes: 26_977_763_328, max_ttl_secs: 2592000, valid_days: 30 },
      { id: "plus", label: "Plus", price_cents: 100, currency: "EUR", max_drop_bytes: 5_402_263_552, max_ttl_secs: 604800, valid_days: 30 },
      { id: "vault", label: "Vault", price_cents: 1000, currency: "EUR", max_drop_bytes: 53_955_526_656, max_ttl_secs: 7776000, valid_days: 30 },
    ];
    assert.equal(mainMod.recommendTierForSize(5 * GIB, tiers)?.id, "plus");
    assert.equal(mainMod.recommendTierForSize(25 * GIB, tiers)?.id, "pro");
    assert.equal(mainMod.recommendTierForSize(50 * GIB, tiers)?.id, "vault");
    assert.equal(mainMod.recommendTierForSize(200 * GIB, tiers), null);
    assert.equal(mainMod.recommendTierForSize(0, tiers), null);
  });

  it("isSameOriginPaymentPath and isSafeCheckoutUrl block XSS and open redirects", () => {
    assert.equal(mainMod.isSameOriginPaymentPath("/buy"), true);
    assert.equal(mainMod.isSameOriginPaymentPath("/payments/v1"), true);
    assert.equal(mainMod.isSameOriginPaymentPath("//evil.example/buy"), false);
    assert.equal(mainMod.isSameOriginPaymentPath("/buy/../admin"), false);
    assert.equal(mainMod.isSameOriginPaymentPath("/buy?x=1"), false);
    assert.equal(mainMod.isSameOriginPaymentPath("https://pay.example"), false);
    assert.equal(mainMod.isSameOriginPaymentPath(undefined), false);

    assert.equal(mainMod.isSafeCheckoutUrl("/buy/demo-checkout/abc"), true);
    assert.equal(mainMod.isSafeCheckoutUrl("https://btcpay.example/i/123"), true);
    assert.equal(mainMod.isSafeCheckoutUrl("http://127.0.0.1:8090/buy/demo-checkout/abc"), true);
    assert.equal(mainMod.isSafeCheckoutUrl("http://evil.example/phish"), false);
    assert.equal(mainMod.isSafeCheckoutUrl("https://user:pass@btcpay.example/i/123"), false);
    assert.equal(mainMod.isSafeCheckoutUrl("javascript:alert(1)"), false);
    assert.equal(mainMod.isSafeCheckoutUrl("data:text/html,hi"), false);
    assert.equal(mainMod.isSafeCheckoutUrl("//evil.example/phish"), false);
  });

  it("formatTierPrice formats EUR, USD, GBP, and fallback currencies", () => {
    assert.equal(mainMod.formatTierPrice(100, "EUR"), "€1");
    assert.equal(mainMod.formatTierPrice(350, "EUR"), "€3.50");
    assert.equal(mainMod.formatTierPrice(500, "USD"), "$5");
    assert.equal(mainMod.formatTierPrice(200, "GBP"), "£2");
    assert.equal(mainMod.formatTierPrice(1000, "CHF"), "10 CHF");
  });
});

describe("Phase 25B RFC 9474 Blind-RSA, .ndcredits passbook, and quota math (v2.7.0)", () => {
  function b64UrlToBigInt(b64u) {
    const bytes = urlMod.base64UrlDecode(b64u);
    assert.ok(bytes, "valid base64url JWK integer");
    return blindRsaMod.bytesToBigInt(bytes);
  }

  function makeTestRsa2048() {
    const { publicKey, privateKey } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicExponent: 65537,
    });
    const spkiDer = new Uint8Array(
      publicKey.export({ type: "spki", format: "der" })
    );
    const jwk = privateKey.export({ format: "jwk" });
    return {
      spkiDer,
      spkiB64: urlMod.base64UrlEncode(spkiDer),
      n: b64UrlToBigInt(jwk.n),
      d: b64UrlToBigInt(jwk.d),
    };
  }

  it("parseRsa2048SpkiDer / parseRsa2048SpkiB64 accepts canonical 294 B SPKI DER and rejects 3072-bit, even modulus, short modulus, and e != 65537", () => {
    const kp = makeTestRsa2048();
    assert.equal(kp.spkiDer.length, 294);

    const parsed = blindRsaMod.parseRsa2048SpkiDer(kp.spkiDer);
    assert.equal(parsed.n, kp.n);
    assert.equal(parsed.e, 65537n);

    const parsedB64 = blindRsaMod.parseRsa2048SpkiB64(kp.spkiB64);
    assert.equal(parsedB64.n, kp.n);

    // Reject 3072-bit RSA SPKI DER
    const kp3072 = generateKeyPairSync("rsa", {
      modulusLength: 3072,
      publicExponent: 65537,
    });
    const spki3072 = new Uint8Array(
      kp3072.publicKey.export({ type: "spki", format: "der" })
    );
    assert.throws(() => blindRsaMod.parseRsa2048SpkiDer(spki3072), /294 bytes/);

    // Reject even modulus
    const evenMod = new Uint8Array(kp.spkiDer);
    evenMod[24 + 9 + 255] &= 0xfe;
    assert.throws(() => blindRsaMod.parseRsa2048SpkiDer(evenMod), /odd/);

    // Reject < 2048-bit modulus (MSB cleared)
    const shortMod = new Uint8Array(kp.spkiDer);
    shortMod[24 + 9] &= 0x7f;
    assert.throws(
      () => blindRsaMod.parseRsa2048SpkiDer(shortMod),
      /exact 2048 bits/
    );

    // Reject e != 65537 (both mutated byte and real e=17 SPKI)
    const badExp = new Uint8Array(kp.spkiDer);
    badExp[293] = 0x03;
    assert.throws(() => blindRsaMod.parseRsa2048SpkiDer(badExp), /65537/);

    const kpExp17 = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicExponent: 17,
    });
    const spkiExp17 = new Uint8Array(
      kpExp17.publicKey.export({ type: "spki", format: "der" })
    );
    assert.throws(() => blindRsaMod.parseRsa2048SpkiDer(spkiExp17));
  });

  it("RFC 9474 RSABSSA-SHA384-PSS-Randomized round-trip: blindMessage -> raw RSA sign -> unblindAndVerify (plus negative tamper/wrong-key checks)", async () => {
    const kp = makeTestRsa2048();
    const otherKp = makeTestRsa2048();

    const state = await blindRsaMod.blindMessage(kp.spkiDer);
    assert.equal(state.preparedMsg.length, 64);
    assert.equal(state.blindedMsg.length, 256);
    assert.equal(state.rInv.length, 256);

    // Raw RSA textbook sign oracle: z = blinded^d mod n
    const blindedInt = blindRsaMod.bytesToBigInt(state.blindedMsg);
    assert.ok(blindedInt > 1n && blindedInt < kp.n);
    const zInt = blindRsaMod.modPow(blindedInt, kp.d, kp.n);
    const blindSig = blindRsaMod.bigIntToBytes(zInt, 256);

    const sig = await blindRsaMod.unblindAndVerify(
      kp.spkiDer,
      state.preparedMsg,
      state.rInv,
      blindSig
    );
    assert.equal(sig.length, 256);

    // Token format round-trip (442 chars)
    const token = blindRsaMod.formatCreditToken(
      "2027-01",
      state.preparedMsg,
      sig
    );
    assert.equal(token.length, 442);
    const parsedTok = blindRsaMod.parseCreditToken(token);
    assert.equal(parsedTok.kid, "2027-01");
    assert.deepEqual(parsedTok.preparedMsg, state.preparedMsg);
    assert.deepEqual(parsedTok.sig, sig);

    // Negative: tampered blind signature
    const tamperedSig = new Uint8Array(blindSig);
    tamperedSig[0] ^= 0x01;
    await assert.rejects(() =>
      blindRsaMod.unblindAndVerify(
        kp.spkiDer,
        state.preparedMsg,
        state.rInv,
        tamperedSig
      )
    );

    // Negative: tampered preparedMsg
    const tamperedMsg = new Uint8Array(state.preparedMsg);
    tamperedMsg[63] ^= 0x80;
    await assert.rejects(() =>
      blindRsaMod.unblindAndVerify(
        kp.spkiDer,
        tamperedMsg,
        state.rInv,
        blindSig
      )
    );

    // Negative: wrong public key
    await assert.rejects(() =>
      blindRsaMod.unblindAndVerify(
        otherKp.spkiDer,
        state.preparedMsg,
        state.rInv,
        blindSig
      )
    );

    // Negative: blind signature >= n
    const nBytes = blindRsaMod.bigIntToBytes(kp.n, 256);
    await assert.rejects(
      () =>
        blindRsaMod.unblindAndVerify(
          kp.spkiDer,
          state.preparedMsg,
          state.rInv,
          nBytes
        ),
      /modulus/
    );
  });

  it("ndc1. token and .ndcredits passbook parse/format handle epoch_cert comments and deduplication", () => {
    const makeFakeTok = (kid, fill) => {
      const msg = new Uint8Array(64).fill(fill);
      const sig = new Uint8Array(256).fill(fill ^ 0x5a);
      return blindRsaMod.formatCreditToken(kid, msg, sig);
    };
    const makeFakeCert = (kid) => {
      const payload = urlMod.base64UrlEncode(
        new TextEncoder().encode(JSON.stringify({ v: 1, kid }))
      );
      const sig = urlMod.base64UrlEncode(new Uint8Array(64).fill(0x33));
      return `ndec1.${payload}.${sig}`;
    };

    const t1 = makeFakeTok("2027-01", 0x11);
    const t2 = makeFakeTok("2027-01", 0x22);
    const t3 = makeFakeTok("2027-02", 0x33);
    const cert1 = makeFakeCert("2027-01");
    const cert2 = makeFakeCert("2027-02");

    assert.equal(t1.length, 442);
    assert.throws(() => blindRsaMod.parseCreditToken(`${t1}=`));
    assert.throws(() => blindRsaMod.parseCreditToken(t1.replace("ndc1.", "ndc2.")));
    assert.throws(() => blindRsaMod.parseCreditToken(t1.slice(0, -1)));

    const rawPassbook = [
      "# NullDrop Quota Credits",
      "",
      `# epoch_cert:2027-01:${cert1}`,
      `# epoch_cert:2027-02:${cert2}`,
      t1,
      "# comment ignored",
      t1, // duplicate should be deduplicated
      t3,
      t2,
      "",
    ].join("\n");

    const pb = blindRsaMod.parsePassbook(rawPassbook);
    assert.deepEqual(pb.credits, [t1, t3, t2]);
    assert.equal(pb.epochCerts["2027-01"], cert1);
    assert.equal(pb.epochCerts["2027-02"], cert2);

    // Format with only 2027-02 remaining omits unused 2027-01 epoch_cert
    const formatted = blindRsaMod.formatPassbook([t3], pb.epochCerts);
    assert.ok(formatted.includes(`# epoch_cert:2027-02:${cert2}`));
    assert.equal(formatted.includes("epoch_cert:2027-01:"), false);
    assert.ok(formatted.includes(t3));
  });

  it("crossCheckEpochKeys validates matching keys and rejects key-tagging mismatch", async () => {
    const kp = makeTestRsa2048();
    const spkiSha256 = createHash("sha256").update(kp.spkiDer).digest("hex");
    const certPayload = urlMod.base64UrlEncode(
      new TextEncoder().encode(
        JSON.stringify({
          v: 1,
          kid: "2027-01",
          expires_at: "2027-04-01T00:00:00Z",
          rsa_spki_b64: kp.spkiB64,
        })
      )
    );
    const cert = `ndec1.${certPayload}.${urlMod.base64UrlEncode(new Uint8Array(64).fill(0x77))}`;

    const vendingEpoch = {
      kid: "2027-01",
      expires_at: "2027-04-01T00:00:00Z",
      rsa_spki_b64: kp.spkiB64,
      spki_sha256: spkiSha256,
      cert,
    };

    const okUnpinned = await blindRsaMod.crossCheckEpochKeys(vendingEpoch, []);
    assert.equal(okUnpinned.spkiSha256, spkiSha256);

    const okPinned = await blindRsaMod.crossCheckEpochKeys(vendingEpoch, [
      { kid: "2027-01", spki_sha256: spkiSha256 },
    ]);
    assert.equal(okPinned.kid, "2027-01");

    await assert.rejects(
      () =>
        blindRsaMod.crossCheckEpochKeys(vendingEpoch, [
          { kid: "2027-01", spki_sha256: "00".repeat(32) },
        ]),
      /key-tagging/
    );
  });

  it("creditsRequired (256 MiB unit, 1x <= 30d vs 2x 31-90d), formatCreditsAsGib, exactPurbWireV2, checkSufficientBalance, and selectCreditBatches", () => {
    const GIB = 1_073_741_824;
    const UNIT = 268_435_456; // 256 MiB
    assert.equal(blindRsaMod.CREDIT_UNIT_BYTES, UNIT);
    assert.equal(blindRsaMod.MAX_CREDITS_PER_REQUEST, 64);

    const wire1Unit = blindRsaMod.exactPurbWireV2(UNIT);
    const wire1GiB = blindRsaMod.exactPurbWireV2(GIB);
    assert.equal(wire1GiB, 1_082_130_432);
    assert.equal(blindRsaMod.exactPurbWireV2(5 * GIB), 5_402_263_552);

    assert.equal(blindRsaMod.creditsRequired(wire1Unit, undefined), 1);
    assert.equal(blindRsaMod.creditsRequired(wire1Unit, 30 * 86_400), 1);
    assert.equal(blindRsaMod.creditsRequired(wire1Unit, 30 * 86_400 + 1), 2);
    assert.equal(blindRsaMod.creditsRequired(wire1Unit, 90 * 86_400), 2);

    // 1 byte past 256 MiB PURB capacity requires 2 units (512 MiB)
    assert.equal(blindRsaMod.creditsRequired(wire1Unit + 1, 7 * 86_400), 2);
    assert.equal(blindRsaMod.creditsRequired(wire1Unit + 1, 90 * 86_400), 4);

    // 500 MB upload uses 2 credits (0.5 GiB), leaving 18 credits (4.5 GiB) on a 5 GiB (20-credit) pack
    const wire500MB = blindRsaMod.exactPurbWireV2(500_000_000);
    const used500MB = blindRsaMod.creditsRequired(wire500MB, 7 * 86_400);
    assert.equal(used500MB, 2);
    // Exact 50 GiB and 100 GiB PURB wire sizes MUST NOT overshoot 200 / 400 units
    assert.equal(
      blindRsaMod.unitsForWireBytes(blindRsaMod.exactPurbWireV2(50 * GIB), UNIT),
      200
    );
    assert.equal(
      blindRsaMod.unitsForWireBytes(blindRsaMod.exactPurbWireV2(100 * GIB), UNIT),
      400
    );
    assert.equal(blindRsaMod.formatCreditsAsGib(20), "5.0 GiB");
    assert.equal(blindRsaMod.formatCreditsAsGib(20 - used500MB), "4.5 GiB");
    assert.equal(blindRsaMod.formatCreditsAsGib(1), "0.25 GiB");
    assert.equal(blindRsaMod.formatCreditsAsGib(0), "0 GiB");

    assert.equal(blindRsaMod.maxGibForDrop(800, 2), 400);
    assert.deepEqual(
      blindRsaMod.checkSufficientBalance(3, wire1Unit + 1, 90 * 86_400),
      { ok: false, required: 4, available: 3 }
    );
    assert.deepEqual(
      blindRsaMod.checkSufficientBalance(4, wire1Unit + 1, 90 * 86_400),
      { ok: true, required: 4, available: 4 }
    );

    const mkTok = (kid, i) =>
      blindRsaMod.formatCreditToken(
        kid,
        new Uint8Array(64).fill(i),
        new Uint8Array(256).fill(i + 1)
      );
    const certs = {
      "2027-01": `ndec1.${urlMod.base64UrlEncode(new Uint8Array(10).fill(1))}.${urlMod.base64UrlEncode(new Uint8Array(64).fill(2))}`,
      "2027-02": `ndec1.${urlMod.base64UrlEncode(new Uint8Array(10).fill(3))}.${urlMod.base64UrlEncode(new Uint8Array(64).fill(4))}`,
    };
    const tokensEpochA = Array.from({ length: 66 }, (_, i) =>
      mkTok("2027-01", i + 1)
    );
    const tokensEpochB = [mkTok("2027-02", 99)];

    // Single initial request rejects combining 2 unpinned kids
    assert.throws(
      () =>
        blindRsaMod.selectCreditBatches(
          [tokensEpochA[0], tokensEpochB[0]],
          certs,
          new Set(),
          2,
          { singleRequest: true }
        ),
      /Cannot combine two unpinned epoch keys/
    );

    // Multi-batch splits > 64 per request and separates unpinned kids
    const batches = blindRsaMod.selectCreditBatches(
      [...tokensEpochA, ...tokensEpochB],
      certs,
      new Set(),
      67
    );
    assert.equal(batches.length, 3);
    assert.equal(batches[0].credits.length, 64);
    assert.equal(batches[1].credits.length, 2);
    assert.equal(batches[2].credits.length, 1);
    assert.equal(batches[0].unpinnedKid, "2027-01");
    assert.equal(batches[2].unpinnedKid, "2027-02");
  });

  it("mapErrorToUx maps CREDIT_USED and EPOCH_* error codes with non-probing guidance", () => {
    const creditUsedUx = apiMod.mapErrorToUx(
      new apiMod.RelayHttpError(403, "CREDIT_USED", "already spent"),
      "send"
    );
    assert.equal(creditUsedUx.code, "403");
    assert.ok(creditUsedUx.detail.toLowerCase().includes("auto-skipping"));
    assert.ok(creditUsedUx.detail.includes("Tor"));

    for (const [code, status] of [
      ["CREDIT_INVALID", 403],
      ["CREDIT_EXPIRED", 403],
      ["CREDIT_LIMIT_EXCEEDED", 400],
      ["EPOCH_UNKNOWN", 400],
      ["EPOCH_CERT_INVALID", 403],
      ["INSUFFICIENT_CREDITS", 402],
    ]) {
      const ux = apiMod.mapErrorToUx(
        new apiMod.RelayHttpError(status, code, ""),
        "send"
      );
      assert.equal(ux.code, String(status));
      assert.ok(ux.title.length > 0 && ux.detail.length > 0);
    }
  });

  it("choosePreferredEpoch prefers current UTC month M over [M-2, M-1, M, M+1]", () => {
    const now = new Date("2027-03-15T12:00:00Z");
    const epochs = [
      { kid: "2027-01" },
      { kid: "2027-02" },
      { kid: "2027-03" },
      { kid: "2027-04" },
    ];
    assert.equal(blindRsaMod.choosePreferredEpoch(epochs, now)?.kid, "2027-03");
    assert.equal(
      blindRsaMod.choosePreferredEpoch([{ kid: "2027-01" }, { kid: "2027-04" }], now)?.kid,
      "2027-04"
    );
    assert.equal(
      blindRsaMod.choosePreferredEpoch([{ kid: "2027-01" }, { kid: "2027-02" }], now)?.kid,
      "2027-02"
    );
    assert.equal(blindRsaMod.choosePreferredEpoch([], now), null);
  });
});
