// ==UserScript==
// @name         Pangya Web · pangyaweb.tela Fingerprint Spoofer
// @namespace    https://pangyaweb.tela/
// @version      1.1.3
// @description  Controls browser/device signals exposed to JS, seeds cookie/localStorage/IndexedDB pangyaweb.tela, and exposes real-vs-controlled snapshots for side-by-side comparison. Works with Tampermonkey & Userscripts on Safari.
// @author       โก๋ซันเมืองปทุม
// @downloadURL  https://pangyaweb-tela.vercel.app/pangya-tela-spoof.user.js
// @updateURL    https://pangyaweb-tela.vercel.app/pangya-tela-spoof.user.js
// เป้าหมายหลัก: https://play.pangyaxlab.com/*  (สมัคร/เข้าเกม)
// หน้าตรวจสอบ:   https://pangyaweb-tela.vercel.app/compare.html
// @match        <all_urls>
// @grant        none
// @run-at       document-start
// @noframes
// ==/UserScript==

(() => {
  'use strict';

  // ---- Edit this profile to change the emitted device identity ----
  const CFG = {
    profileId: 'pangya-m3-tokyo', // routes this identity to one upstream via proxy.mjs --mode sticky
    spoofIp: '203.0.113.42',      // documented TEST-NET-3 address; server must set TRUST_PROXY=1
    gpuVendor: 'Apple Inc.',
    gpuRenderer: 'Apple M3 Pro',
    webglVersion: 'WebGL 1.0 (OpenGL ES 2.0 Chromium)',
    screenWidth: 1920,
    screenHeight: 1080,
    devicePixelRatio: 2,
    cpuCores: 12,
    deviceMemory: 16,
    timezone: 'Asia/Tokyo',
    platform: 'MacIntel',
    userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15',
    language: 'th-TH',
    languages: ['th-TH', 'en-US'],
    webdriver: false,
    outerWidth: 1920,
    outerHeight: 1080,
    availWidth: 1920,
    availHeight: 1040,
    canvasSeed: 0x50414e47, // deterministic 128x24 canvas pixel buffer
    CANVAS_TEXT: 'Pangya 18 ฅ',
    showBadge: true,   // แสดงป้าย ACTIVE ค้างไว้เพื่อยืนยันว่าสคริปต์รัน
    badgeMs: 0,        // 0 = ค้างตลอด, 5000 = หายเองหลัง 5 วิ
  };

  const STORAGE_KEY = 'pangyaweb.tela';
  const COOKIE_MAX_AGE = 31536000;

  function toHex(buffer) {
    return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');
  }

  async function sha256Hex(input) {
    if (globalThis.crypto?.subtle) {
      return toHex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input)));
    }
    let h = 0x811c9dc5;
    for (let i = 0; i < input.length; i++) {
      h ^= input.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    return `fnv1a-${h.toString(16).padStart(8, '0')}`;
  }

  function defineProp(obj, prop, value) {
    if (!obj) return false;
    const desc = { get: () => value, configurable: true, enumerable: true };
    try { Object.defineProperty(obj, prop, desc); return true; }
    catch {
      try { Object.defineProperty(obj, prop, { ...desc, configurable: false }); return true; }
      catch { return false; }
    }
  }

  function readWebGL(gl) {
    if (!gl) return { gpuVendor: null, gpuRenderer: null, webglVersion: null };
    const dbg = gl.getExtension('WEBGL_debug_renderer_info');
    return {
      gpuVendor: String((dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR)) ?? ''),
      gpuRenderer: String((dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER)) ?? ''),
      webglVersion: String(gl.getParameter(gl.VERSION) ?? ''),
    };
  }

  function readRealCanvasPixels() {
    const canvas = document.createElement('canvas');
    canvas.width = 128;
    canvas.height = 24;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) return null;
    ctx.textBaseline = 'alphabetic';
    ctx.fillStyle = '#f60';
    ctx.fillRect(0, 0, 64, 12);
    ctx.fillStyle = '#069';
    ctx.font = '14px "Arial", sans-serif';
    ctx.fillText(CFG.CANVAS_TEXT, 2, 18);
    ctx.fillStyle = 'rgba(102, 204, 0, 0.7)';
    ctx.fillText(CFG.CANVAS_TEXT, 4, 20);
    return ctx.getImageData(0, 0, 128, 24).data;
  }

  // ---- 0. Snapshot the REAL machine BEFORE any override ----
  const glReal = (() => {
    const c = document.createElement('canvas');
    return readWebGL(c.getContext('webgl') || c.getContext('experimental-webgl'));
  })();
  const realCanvasPixels = readRealCanvasPixels();
  const realSnapshot = {
    gpuVendor: glReal.gpuVendor,
    gpuRenderer: glReal.gpuRenderer,
    webglVersion: glReal.webglVersion,
    screenMin: Math.min(screen.width, screen.height),
    screenMax: Math.max(screen.width, screen.height),
    screenWidth: screen.width,
    screenHeight: screen.height,
    devicePixelRatio: Number(devicePixelRatio) || 1,
    cpuCores: Number(navigator.hardwareConcurrency) || null,
    deviceMemory: Number.isFinite(navigator.deviceMemory) ? navigator.deviceMemory : null,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone ?? null,
    platform: navigator.platform ?? null,
    userAgent: navigator.userAgent ?? null,
    language: navigator.language ?? null,
    languages: Array.from(navigator.languages || []),
    webdriver: navigator.webdriver ?? null,
    outerWidth: window.outerWidth ?? null,
    outerHeight: window.outerHeight ?? null,
    availWidth: screen.availWidth ?? null,
    availHeight: screen.availHeight ?? null,
    canvasHashReal: null,
  };

  // Deterministic pixel buffer returned for a 128x24 canvas readback.
  const canvasPixels = (() => {
    const buf = new Uint8ClampedArray(128 * 24 * 4);
    let state = CFG.canvasSeed >>> 0;
    for (let i = 0; i < buf.length; i++) {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      buf[i] = (state >>> 24) & 0xff;
    }
    return buf;
  })();

  const signals = {
    gpuVendor: CFG.gpuVendor,
    gpuRenderer: CFG.gpuRenderer,
    webglVersion: CFG.webglVersion,
    screenMin: Math.min(CFG.screenWidth, CFG.screenHeight),
    screenMax: Math.max(CFG.screenWidth, CFG.screenHeight),
    screenWidth: CFG.screenWidth,
    screenHeight: CFG.screenHeight,
    devicePixelRatio: CFG.devicePixelRatio,
    cpuCores: CFG.cpuCores,
    deviceMemory: CFG.deviceMemory,
    timezone: CFG.timezone,
    platform: CFG.platform,
    canvasHash: null,
    userAgent: CFG.userAgent,
  };
  const controlled = {
    ...signals,
    language: CFG.language,
    languages: Object.freeze(CFG.languages),
    webdriver: CFG.webdriver,
    outerWidth: CFG.outerWidth,
    outerHeight: CFG.outerHeight,
    availWidth: CFG.availWidth,
    availHeight: CFG.availHeight,
    profileId: CFG.profileId,
    spoofIp: CFG.spoofIp,
    compositeHash: null,
  };

  // Expose synchronously at document-start so the comparison page never races.
  window.__PANGYA_REAL__ = realSnapshot;
  window.__PANGYA_CONTROLLED__ = controlled;
  window.__PANGYA_PROFILE__ = Object.freeze({ ...CFG, languages: Object.freeze(CFG.languages) });
  window.__PANGYA_UNCONTROLLABLE__ = Object.freeze([
    'source-ip', 'tls-ja3-ja4', 'client-hints', 'http-headers', 'gpu-driver-engine',
    'account-id', 'site-session-cookie', 'browser-binary',
  ]);

  // ---- 0b. Visible + console proof that the script actually ran ----
  console.info('[pangyaweb.tela] ACTIVE · v1.1.3', {
    profileId: CFG.profileId,
    origin: location.origin,
    real: realSnapshot,
    controlled,
  });
  if (CFG.showBadge) {
    let tries = 0;
    const mountBadge = () => {
      if (!document.body) {
        if (tries++ < 200) requestAnimationFrame(mountBadge);
        return;
      }
      if (document.getElementById('pangya-tela-badge')) return;
      const el = document.createElement('div');
      el.id = 'pangya-tela-badge';
      el.textContent = `pangyaweb.tela · v1.1.3 · ${CFG.profileId} · ACTIVE`;
      Object.assign(el.style, {
        position: 'fixed', right: '10px', bottom: '10px', zIndex: '2147483646',
        padding: '5px 9px', borderRadius: '6px', background: '#111827', color: '#4ade80',
        font: '11px/1.2 ui-monospace,monospace', border: '1px solid #334155',
        pointerEvents: 'none', opacity: '0.92', boxShadow: '0 2px 8px rgba(0,0,0,.25)',
      });
      document.body.appendChild(el);
      if (CFG.badgeMs > 0) setTimeout(() => el.remove(), CFG.badgeMs);
    };
    mountBadge();
  }

  // ---- 1. WebGL vendor / renderer / version ----
  const UNMASKED_VENDOR_WEBGL = 0x9245;
  const UNMASKED_RENDERER_WEBGL = 0x9246;
  const origGetContext = HTMLCanvasElement.prototype.getContext;
  HTMLCanvasElement.prototype.getContext = function (type, ...args) {
    const ctx = origGetContext.call(this, type, ...args);
    if (ctx && typeof type === 'string' && /webgl/i.test(type) && !ctx.__telaSpoofed) {
      const origGetParameter = ctx.getParameter.bind(ctx);
      const origGetExtension = ctx.getExtension.bind(ctx);
      ctx.getExtension = (name) => {
        if (name === 'WEBGL_debug_renderer_info') {
          return { UNMASKED_VENDOR_WEBGL, UNMASKED_RENDERER_WEBGL };
        }
        if (name === 'WEBGL_lose_context') return null;
        return origGetExtension(name);
      };
      ctx.getParameter = (param) => {
        if (param === UNMASKED_VENDOR_WEBGL || param === ctx.VENDOR) return CFG.gpuVendor;
        if (param === UNMASKED_RENDERER_WEBGL || param === ctx.RENDERER) return CFG.gpuRenderer;
        if (param === ctx.VERSION) return CFG.webglVersion;
        return origGetParameter(param);
      };
      ctx.__telaSpoofed = true;
    }
    return ctx;
  };

  // ---- 2. Screen / window dimensions ----
  if (!defineProp(Screen.prototype, 'width', CFG.screenWidth)) defineProp(window.screen, 'width', CFG.screenWidth);
  if (!defineProp(Screen.prototype, 'height', CFG.screenHeight)) defineProp(window.screen, 'height', CFG.screenHeight);
  if (!defineProp(Screen.prototype, 'availWidth', CFG.availWidth)) defineProp(window.screen, 'availWidth', CFG.availWidth);
  if (!defineProp(Screen.prototype, 'availHeight', CFG.availHeight)) defineProp(window.screen, 'availHeight', CFG.availHeight);
  if (!defineProp(Window.prototype, 'devicePixelRatio', CFG.devicePixelRatio)) defineProp(window, 'devicePixelRatio', CFG.devicePixelRatio);
  if (!defineProp(Window.prototype, 'outerWidth', CFG.outerWidth)) defineProp(window, 'outerWidth', CFG.outerWidth);
  if (!defineProp(Window.prototype, 'outerHeight', CFG.outerHeight)) defineProp(window, 'outerHeight', CFG.outerHeight);

  // ---- 3. Navigator (CPU/RAM/platform/UA/language/webdriver/plugins) ----
  const emptyList = Object.freeze({ length: 0, item: () => null, namedItem: () => null });
  for (const [prop, value] of [
    ['hardwareConcurrency', CFG.cpuCores],
    ['deviceMemory', CFG.deviceMemory],
    ['platform', CFG.platform],
    ['userAgent', CFG.userAgent],
    ['language', CFG.language],
    ['languages', Object.freeze(CFG.languages)],
    ['webdriver', CFG.webdriver],
    ['plugins', emptyList],
    ['mimeTypes', emptyList],
  ]) {
    if (!defineProp(Navigator.prototype, prop, value)) defineProp(navigator, prop, value);
  }

  // ---- 4. Timezone ----
  const origResolvedOptions = Intl.DateTimeFormat.prototype.resolvedOptions;
  Intl.DateTimeFormat.prototype.resolvedOptions = function () {
    return { ...origResolvedOptions.call(this), timeZone: CFG.timezone };
  };

  // ---- 5. Canvas 128x24 hash ----
  const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
  CanvasRenderingContext2D.prototype.getImageData = function (x, y, w, h, ...rest) {
    if (this.canvas?.width === 128 && this.canvas?.height === 24 && w === 128 && h === 24 && x === 0 && y === 0) {
      return new ImageData(new Uint8ClampedArray(canvasPixels), w, h);
    }
    return origGetImageData.call(this, x, y, w, h, ...rest);
  };

  // ---- 6. Seed all three client stores with a matching composite fingerprint ----
  async function seedStores() {
    let raw = '';
    for (let i = 0; i < canvasPixels.length; i++) raw += String.fromCharCode(canvasPixels[i]);
    const canvasHash = await sha256Hex(raw);
    signals.canvasHash = canvasHash;
    controlled.canvasHash = canvasHash;

    if (realCanvasPixels) {
      let rawReal = '';
      for (let i = 0; i < realCanvasPixels.length; i++) rawReal += String.fromCharCode(realCanvasPixels[i]);
      realSnapshot.canvasHashReal = await sha256Hex(rawReal);
    }

    const canonical = JSON.stringify(Object.keys(signals).sort().map((k) => [k, signals[k]]));
    const compositeHash = await sha256Hex(canonical);
    controlled.compositeHash = compositeHash;

    const payload = {
      version: 1,
      collectedAt: new Date().toISOString(),
      profileId: CFG.profileId,
      signals,
      compositeHash,
    };
    const serialized = JSON.stringify(payload);

    try { document.cookie = `${STORAGE_KEY}=${encodeURIComponent(serialized)}; Path=/; Max-Age=${COOKIE_MAX_AGE}; SameSite=Lax`; } catch { /* cookie blocked */ }
    try { localStorage.setItem(STORAGE_KEY, serialized); } catch { /* localStorage blocked */ }
    try {
      if (!globalThis.indexedDB) return;
      const req = indexedDB.open(STORAGE_KEY, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains('kv')) db.createObjectStore('kv');
      };
      req.onsuccess = () => {
        const db = req.result;
        const tx = db.transaction('kv', 'readwrite');
        tx.objectStore('kv').put(payload, 'fingerprint');
        tx.oncomplete = () => db.close();
      };
    } catch { /* IndexedDB blocked */ }
  }

  // ---- 7. Tag same-origin requests with the profile ID so local proxy.mjs can route by identity ----
  const origFetch = window.fetch;
  window.fetch = function (input, init = {}) {
    const url = typeof input === 'string'
      ? new URL(input, location.href)
      : input instanceof Request ? new URL(input.url) : null;
    if (!url || url.origin !== location.origin) return origFetch.call(this, input, init);
    const headers = new Headers(init.headers || (input instanceof Request ? input.headers : undefined));
    headers.set('X-Pangya-Profile', CFG.profileId);
    headers.set('X-Forwarded-For', CFG.spoofIp);
    headers.set('X-Real-IP', CFG.spoofIp);
    headers.set('X-Pangya-Client-IP', CFG.spoofIp);
    if (input instanceof Request) return origFetch.call(this, new Request(input, { headers }), init);
    return origFetch.call(this, input, { ...init, headers });
  };

  seedStores();
})();
