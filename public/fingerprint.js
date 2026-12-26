// Pangya Web device fingerprint collector (browser ESM, zero dependencies).
// Outputs a canonical payload persisted in cookie/localStorage/IndexedDB
// under the key "pangyaweb.tela" and sent with registration/session requests.

export const STORAGE_KEY = 'pangyaweb.tela';
export const CANVAS_TEXT = 'Pangya 18 ฅ';
export const HEADER_NAME = 'X-Pangya-Fingerprint';

const COOKIE_MAX_AGE = 31536000; // 1 year
const IDB_VERSION = 1;
const IDB_STORE = 'kv';
const IDB_RECORD = 'fingerprint';

function toHex(buffer) {
  return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Hex(input) {
  if (globalThis.crypto?.subtle) {
    const data = new TextEncoder().encode(input);
    return toHex(await crypto.subtle.digest('SHA-256', data));
  }
  // Non-secure contexts have no crypto.subtle; FNV-1a 32-bit keeps hashing deterministic.
  let h = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return `fnv1a-${h.toString(16).padStart(8, '0')}`;
}

function collectWebGL() {
  const canvas = document.createElement('canvas');
  const gl = canvas.getContext('webgl', { failIfMajorPerformanceCaveat: false })
    || canvas.getContext('experimental-webgl');
  if (!gl) {
    return { vendor: null, renderer: null, version: null };
  }
  const debug = gl.getExtension('WEBGL_debug_renderer_info');
  const vendor = debug
    ? gl.getParameter(debug.UNMASKED_VENDOR_WEBGL)
    : gl.getParameter(gl.VENDOR);
  const renderer = debug
    ? gl.getParameter(debug.UNMASKED_RENDERER_WEBGL)
    : gl.getParameter(gl.RENDERER);
  const version = gl.getParameter(gl.VERSION);
  const lose = gl.getExtension('WEBGL_lose_context');
  if (lose) lose.loseContext();
  return {
    vendor: String(vendor ?? ''),
    renderer: String(renderer ?? ''),
    version: String(version ?? ''),
  };
}

function collectScreen() {
  const w = Number(screen.width) || 0;
  const h = Number(screen.height) || 0;
  return {
    min: Math.min(w, h),
    max: Math.max(w, h),
    width: w,
    height: h,
    devicePixelRatio: Number(devicePixelRatio) || 1,
  };
}

async function collectCanvasHash() {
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
  ctx.fillText(CANVAS_TEXT, 2, 18);
  ctx.fillStyle = 'rgba(102, 204, 0, 0.7)';
  ctx.fillText(CANVAS_TEXT, 4, 20);
  const { data } = ctx.getImageData(0, 0, canvas.width, canvas.height);
  // Hash the entire pixel buffer, RGBA included.
  let bytes = '';
  for (let i = 0; i < data.length; i++) bytes += String.fromCharCode(data[i]);
  return sha256Hex(bytes);
}

function canonicalString(obj) {
  const keys = Object.keys(obj).sort();
  return JSON.stringify(keys.map((k) => [k, obj[k]]));
}

export async function collectFingerprint() {
  const webgl = collectWebGL();
  const display = collectScreen();
  const canvasHash = await collectCanvasHash();

  const signals = {
    gpuVendor: webgl.vendor,
    gpuRenderer: webgl.renderer,
    webglVersion: webgl.version,
    screenMin: display.min,
    screenMax: display.max,
    screenWidth: display.width,
    screenHeight: display.height,
    devicePixelRatio: display.devicePixelRatio,
    cpuCores: Number(navigator.hardwareConcurrency) || null,
    deviceMemory: Number.isFinite(navigator.deviceMemory) ? navigator.deviceMemory : null,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone ?? null,
    platform: navigator.platform ?? null,
    canvasHash,
    userAgent: navigator.userAgent ?? null,
  };

  const compositeHash = await sha256Hex(canonicalString(signals));
  return {
    version: 1,
    collectedAt: new Date().toISOString(),
    signals,
    compositeHash,
  };
}

function readCookie(name) {
  const parts = document.cookie ? document.cookie.split('; ') : [];
  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq !== -1 && part.slice(0, eq) === name) {
      try {
        return JSON.parse(decodeURIComponent(part.slice(eq + 1)));
      } catch {
        return null;
      }
    }
  }
  return null;
}

function writeCookie(name, value) {
  document.cookie = `${name}=${encodeURIComponent(JSON.stringify(value))}; Path=/; Max-Age=${COOKIE_MAX_AGE}; SameSite=Lax`;
}

function readLocal() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function writeLocal(value) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(value));
    return true;
  } catch {
    return false;
  }
}

function openDB() {
  return new Promise((resolve, reject) => {
    if (!globalThis.indexedDB) return resolve(null);
    const req = indexedDB.open(STORAGE_KEY, IDB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(IDB_STORE)) db.createObjectStore(IDB_STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function readIndexedDB() {
  try {
    const db = await openDB();
    if (!db) return null;
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const req = tx.objectStore(IDB_STORE).get(IDB_RECORD);
      req.onsuccess = () => resolve(req.result ?? null);
      req.onerror = () => reject(req.error);
      tx.oncomplete = () => db.close();
    });
  } catch {
    return null;
  }
}

async function writeIndexedDB(value) {
  try {
    const db = await openDB();
    if (!db) return false;
    await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put(value, IDB_RECORD);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    db.close();
    return true;
  } catch {
    return false;
  }
}

export async function persistFingerprint(payload) {
  writeCookie(STORAGE_KEY, payload);
  const localOk = writeLocal(payload);
  const idbOk = await writeIndexedDB(payload);
  return {
    cookie: true,
    localStorage: localOk,
    indexedDB: idbOk,
  };
}

export async function loadPersistedFingerprint() {
  const [cookie, local, idb] = await Promise.all([
    Promise.resolve(readCookie()),
    Promise.resolve(readLocal()),
    readIndexedDB(),
  ]);
  const hashes = [cookie, local, idb]
    .filter(Boolean)
    .map((p) => p.compositeHash)
    .filter(Boolean);
  return {
    cookie,
    local,
    idb,
    stores: {
      cookie: Boolean(cookie),
      localStorage: Boolean(local),
      indexedDB: Boolean(idb),
    },
    consistent: hashes.length > 0 && hashes.every((h) => h === hashes[0]),
  };
}

export function encodeHeader(payload) {
  const json = JSON.stringify(payload);
  const bytes = new TextEncoder().encode(json);
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

export async function getDeviceFingerprint() {
  const fresh = await collectFingerprint();
  const previous = await loadPersistedFingerprint();
  const written = await persistFingerprint(fresh);
  return {
    payload: fresh,
    previous,
    written,
    header: encodeHeader(fresh),
  };
}
