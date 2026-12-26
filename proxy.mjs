// Local rotating proxy for pangyaweb.tela profiles.
// Browser userscripts cannot change the source IP; this routes traffic through
// HTTP/SOCKS5 upstreams so the real exit IP changes per profile/connection.
// Node.js >=20, zero external dependencies.
//
// Examples:
//   node proxy.mjs --upstreams "direct"
//   node proxy.mjs --upstreams "http://user:pass@proxy1:8080,socks5://user:pass@proxy2:1080" --mode sticky
//   node proxy.mjs --listen 127.0.0.1:8080 --upstreams "http://1.2.3.4:8080,http://5.6.7.8:8080"

import net from 'node:net';
import http from 'node:http';
import { URL } from 'node:url';

const args = process.argv.slice(2);
function arg(name, fallback) {
  const i = args.indexOf(`--${name}`);
  return i !== -1 && args[i + 1] ? args[i + 1] : fallback;
}

const [listenHost, listenPortStr] = arg('listen', '127.0.0.1:8080').split(':');
const listenPort = Number(listenPortStr) || 8080;
const mode = arg('mode', 'sticky') === 'rotate' ? 'rotate' : 'sticky';
const upstreamRaw = arg('upstreams', 'direct');
const upstreams = upstreamRaw.split(',').map((s) => s.trim()).filter(Boolean).map((raw) => {
  if (raw === 'direct') return { type: 'direct', label: 'direct' };
  const u = new URL(raw);
  return {
    type: u.protocol === 'socks5:' ? 'socks5' : 'http',
    label: `${u.protocol}//${u.host}`,
    host: u.hostname,
    port: Number(u.port) || (u.protocol === 'socks5:' ? 1080 : 8080),
    auth: u.username ? { user: decodeURIComponent(u.username), pass: decodeURIComponent(u.password) } : null,
  };
});

const ipMap = new Map(
  arg('ip-map', '').split(',').filter(Boolean).map((pair) => {
    const [k, v] = pair.split('=');
    return [k?.trim(), v?.trim()];
  })
);
const defaultSpoofIp = arg('spoof-ip', '');

function spoofIpFor(profile) {
  return ipMap.get(profile) || defaultSpoofIp || '';
}

function forwardedIpHeaders(profile) {
  const ip = spoofIpFor(profile);
  return ip ? `X-Forwarded-For: ${ip}\r\nX-Real-IP: ${ip}\r\n` : '';
}

const profileMap = new Map();
let rr = 0;

function pickUpstream(profile) {
  if (upstreams.length === 1) return upstreams[0];
  if (mode === 'rotate') return upstreams[rr++ % upstreams.length];
  const key = profile || 'default';
  if (!profileMap.has(key)) profileMap.set(key, upstreams[rr++ % upstreams.length]);
  return profileMap.get(key);
}

function proxyAuthHeader(up) {
  if (!up.auth) return '';
  return `Proxy-Authorization: Basic ${Buffer.from(`${up.auth.user}:${up.auth.pass}`).toString('base64')}\r\n`;
}

function pipe(a, b) {
  a.pipe(b);
  b.pipe(a);
  a.on('error', () => b.destroy());
  b.on('error', () => a.destroy());
}

// RFC 1928 SOCKS5 CONNECT with optional username/password auth.
function socks5Connect(up, targetHost, targetPort) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(up.port, up.host);
    const onError = (err) => { sock.destroy(); reject(err); };
    sock.once('error', onError);
    sock.once('connect', () => {
      const methods = up.auth ? [0x00, 0x02] : [0x00];
      sock.write(Buffer.from([0x05, methods.length, ...methods]));
      let step = 0;
      let buffered = Buffer.alloc(0);

      sock.on('data', function handler(chunk) {
        buffered = Buffer.concat([buffered, chunk]);
        try {
          if (step === 0) {
            if (buffered.length < 2) return;
            if (buffered[0] !== 0x05 || buffered[1] === 0xff) throw new Error('SOCKS5_AUTH_REJECTED');
            const method = buffered[1];
            buffered = buffered.subarray(2);
            if (method === 0x02) {
              step = 1;
              const user = Buffer.from(up.auth.user);
              const pass = Buffer.from(up.auth.pass);
              sock.write(Buffer.concat([Buffer.from([0x01, user.length]), user, Buffer.from([pass.length]), pass]));
            } else {
              step = 2;
              sendConnect();
            }
          }
          if (step === 1) {
            if (buffered.length < 2) return;
            if (buffered[1] !== 0x00) throw new Error('SOCKS5_USERPASS_FAILED');
            buffered = buffered.subarray(2);
            step = 2;
            sendConnect();
          }
          if (step === 2) {
            if (buffered.length < 4) return;
            if (buffered[1] !== 0x00) throw new Error(`SOCKS5_CONNECT_FAILED_${buffered[1]}`);
            const atyp = buffered[3];
            const addrLen = atyp === 0x01 ? 4 : atyp === 0x04 ? 16 : atyp === 0x03 ? buffered[4] + 1 : 0;
            const need = 4 + addrLen + 2;
            if (buffered.length < need) return;
            sock.removeListener('data', handler);
            sock.removeListener('error', onError);
            buffered = buffered.subarray(need);
            resolve({ sock, head: buffered });
          }
        } catch (err) {
          sock.removeListener('data', handler);
          sock.removeListener('error', onError);
          sock.destroy();
          reject(err);
        }
      });

      function sendConnect() {
        const hostBuf = Buffer.from(targetHost);
        const isIp = net.isIP(targetHost);
        const atyp = isIp === 4 ? 0x01 : isIp === 6 ? 0x04 : 0x03;
        const addr = atyp === 0x03
          ? Buffer.concat([Buffer.from([hostBuf.length]), hostBuf])
          : hostBuf;
        const portBuf = Buffer.alloc(2);
        portBuf.writeUInt16BE(targetPort);
        sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, atyp]), addr, portBuf]));
      }
    });
  });
}

function httpConnectTunnel(up, targetHost, targetPort) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(up.port, up.host);
    const onError = (err) => { sock.destroy(); reject(err); };
    sock.once('error', onError);
    sock.once('connect', () => {
      const req = `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\n${forwardedIpHeaders(profile)}${proxyAuthHeader(up)}\r\n`;
      sock.write(req);
      let buf = Buffer.alloc(0);
      sock.on('data', function handler(chunk) {
        buf = Buffer.concat([buf, chunk]);
        const end = buf.indexOf('\r\n\r\n');
        if (end === -1) return;
        const statusLine = buf.subarray(0, end).toString('utf8').split('\r\n')[0];
        sock.removeListener('data', handler);
        sock.removeListener('error', onError);
        if (!/ 200 /.test(statusLine)) {
          sock.destroy();
          return reject(new Error(`UPSTREAM_CONNECT_FAILED: ${statusLine}`));
        }
        resolve({ sock, head: buf.subarray(end + 4) });
      });
    });
  });
}

async function openTunnel(up, host, port) {
  if (up.type === 'direct') return net.connect(port, host);
  const res = up.type === 'socks5'
    ? await socks5Connect(up, host, port)
    : await httpConnectTunnel(up, host, port);
  if (res.head.length) res.sock.unshift(res.head);
  return res.sock;
}

function readHead(socket) {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const end = buf.indexOf('\r\n\r\n');
      if (end !== -1) {
        socket.removeListener('data', onData);
        socket.removeListener('error', onError);
        resolve({ head: buf.subarray(0, end + 4), rest: buf.subarray(end + 4) });
      }
    };
    const onError = (err) => {
      socket.removeListener('data', onData);
      socket.removeListener('error', onError);
      reject(err);
    };
    socket.on('data', onData);
    socket.on('error', onError);
  });
}

function getHeader(headText, name) {
  const re = new RegExp(`^${name}:\\s*(.+)$`, 'im');
  return headText.match(re)?.[1]?.trim() || null;
}

async function handleConnect(client, firstChunk, headText) {
  const target = firstChunk.toString('utf8').split('\r\n')[0].split(' ')[1] || '';
  const [host, portStr] = target.split(':');
  const port = Number(portStr) || 443;
  const profile = getHeader(headText, 'X-Pangya-Profile');
  const up = pickUpstream(profile);
  try {
    const remote = await openTunnel(up, host, port);
    client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (firstChunk.length > headText.length + 4) {
      remote.write(firstChunk.subarray(headText.length + 4));
    }
    pipe(client, remote);
    console.log(`[CONNECT] profile=${profile || '-'} upstream=${up.label} target=${host}:${port}`);
  } catch (err) {
    client.end(`HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n`);
    console.error(`[CONNECT FAIL] ${err.message}`);
  }
}

async function handleHttp(client, headText, rest) {
  const line = headText.split('\r\n')[0];
  const [method, targetUrl] = line.split(' ');
  const url = new URL(targetUrl);
  const profile = getHeader(headText, 'X-Pangya-Profile');
  const up = pickUpstream(profile);
  try {
    let remote;
    if (up.type === 'direct' || up.type === 'socks5') {
      remote = await openTunnel(up, url.hostname, Number(url.port) || 80);
      const rewritten = headText.replace(/^([A-Z]+ )([^\r\n]+)/, `$1${url.pathname}${url.search}`);
      remote.write(rewritten.replace('\r\n\r\n', `\r\n${forwardedIpHeaders(profile)}\r\n`));
    } else {
      remote = net.connect(up.port, up.host);
      await new Promise((resolve, reject) => {
        remote.once('connect', resolve);
        remote.once('error', reject);
      });
      remote.write(headText.replace(/^([A-Z]+ )([^\r\n]+)/, `$1${url.href}`)
        .replace(/Proxy-Authorization:[^\r\n]+\r\n/i, '')
        .replace(/\r\n\r\n$/, `\r\n${forwardedIpHeaders(profile)}${proxyAuthHeader(up)}\r\n`));
    }
    if (rest.length) remote.write(rest);
    pipe(client, remote);
    console.log(`[HTTP] ${method} profile=${profile || '-'} upstream=${up.label} target=${url.host}`);
  } catch (err) {
    client.end('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n');
    console.error(`[HTTP FAIL] ${err.message}`);
  }
}

const server = net.createServer((client) => {
  client.once('data', async (chunk) => {
    const headText = chunk.toString('utf8');
    const firstLine = headText.split('\r\n')[0];
    try {
      if (firstLine.startsWith('CONNECT ')) {
        await handleConnect(client, chunk, headText.slice(0, headText.indexOf('\r\n\r\n') + 4));
      } else {
        await handleHttp(client, headText.slice(0, headText.indexOf('\r\n\r\n') + 4), chunk.subarray(headText.indexOf('\r\n\r\n') + 4));
      }
    } catch (err) {
      client.end('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n');
      console.error(`[PARSE FAIL] ${err.message}`);
    }
  });
  client.on('error', () => {});
});

server.listen(listenPort, listenHost, () => {
  console.log(`[pangyaweb.tela proxy] http://${listenHost}:${listenPort} | mode=${mode} | upstreams=${upstreams.map((u) => u.label).join(', ')}`);
});
