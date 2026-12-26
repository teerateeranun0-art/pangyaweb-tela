// ==UserScript==
// @name         Pangya Web · pangyaweb.tela Fingerprint Spoofer
// @namespace    https://pangyaweb.tela/
// @version      1.0.0
// @description  Overrides WebGL/Screen/CPU/RAM/Timezone/Platform/UA/Canvas signals and seeds cookie, localStorage, IndexedDB for pangyaweb.tela. Works with Tampermonkey & Userscripts on Safari.
// @author       โก๋ซันเมืองปทุม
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
    canvasSeed: 0x50414e47, // deterministic 128x24 canvas pixel buffer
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
    try {
      Object.defineProperty(obj, prop, desc);
      return true;
    } catch {
      try {
        Object.defineProperty(obj, prop, { ...desc, configurable: false });
        return true;
      } catch {
        return false;
      }
    }
  }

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
          return {
            UNMASKED_VENDOR_WEBGL,
            UNMASKED_RENDERER_WEBGL,
          };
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

  // ---- 2. Screen min/max + devicePixelRatio ----
  if (!defineProp(Screen.prototype, 'width', CFG.screenWidth)) defineProp(window.screen, 'width', CFG.screenWidth);
  if (!defineProp(Screen.prototype, 'height', CFG.screenHeight)) defineProp(window.screen, 'height', CFG.screenHeight);
  if (!defineProp(Window.prototype, 'devicePixelRatio', CFG.devicePixelRatio)) defineProp(window, 'devicePixelRatio', CFG.devicePixelRatio);

  // ---- 3. Navigator CPU / RAM / platform / UA ----
  if (!defineProp(Navigator.prototype, 'hardwareConcurrency', CFG.cpuCores)) defineProp(navigator, 'hardwareConcurrency', CFG.cpuCores);
  if (!defineProp(Navigator.prototype, 'deviceMemory', CFG.deviceMemory)) defineProp(navigator, 'deviceMemory', CFG.deviceMemory);
  if (!defineProp(Navigator.prototype, 'platform', CFG.platform)) defineProp(navigator, 'platform', CFG.platform);
  if (!defineProp(Navigator.prototype, 'userAgent', CFG.userAgent)) defineProp(navigator, 'userAgent', CFG.userAgent);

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
      canvasHash,
      userAgent: CFG.userAgent,
    };
    const canonical = JSON.stringify(Object.keys(signals).sort().map((k) => [k, signals[k]]));
    const payload = {
      version: 1,
      collectedAt: new Date().toISOString(),
      signals,
      compositeHash: await sha256Hex(canonical),
    };
    const serialized = JSON.stringify(payload);

    try {
      document.cookie = `${STORAGE_KEY}=${encodeURIComponent(serialized)}; Path=/; Max-Age=${COOKIE_MAX_AGE}; SameSite=Lax`;
    } catch { /* cookie blocked */ }
    try {
      localStorage.setItem(STORAGE_KEY, serialized);
    } catch { /* localStorage blocked */ }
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
    if (input instanceof Request) {
      return origFetch.call(this, new Request(input, { headers }), init);
    }
    return origFetch.call(this, input, { ...init, headers });
  };

  seedStores();
})();
