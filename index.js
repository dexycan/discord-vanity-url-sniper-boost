const tls = require('tls');
const fs = require('fs');
const https = require('https');
const WebSocket = require('ws');
const extractJsonFromString = require('extract-json-from-string');
require("dns").setDefaultResultOrder("ipv4first");

const TOKEN = "";
const TARGET_GUILD_ID = "";
const TLS_POOL_SIZE = 1;
const DISCORD_HOST = "canary.discord.com";
const GATEWAY_URL = "wss://gateway.discord.gg/?v=9&encoding=json";
const BOOST_THRESHOLD = 14;
const WEBHOOK_URL = "";

const SUPER_PROPS_B64 = "eyJvcyI6IldpbmRvd3MiLCJicm93c2VyIjoiQ2hyb21lIiwiZGV2aWNlIjoiIiwiZGV2aWNlX21vZGVsX25hbWUiOiIiLCJzeXN0ZW1fbG9jYWxlIjoidHItVFIiLCJoYXNfY2xpZW50X21vZHMiOmZhbHNlLCJicm93c2VyX3VzZXJfYWdlbnQiOiJNb3ppbGxhLzUuMCAoV2luZG93cyBOVCAxMC4wOyBXaW42NDsgeDY0KSBBcHBsZVdlYktpdC81MzcuMzYgKEtIVE1MLCBsaWtlIEdlY2tvKSBDaHJvbWUvMTU3LjAuMC4wIFNhZmFyaS81MzcuMzYiLCJicm93c2VyX3ZlcnNpb24iOiIxNTcuMC4wLjAiLCJvc192ZXJzaW9uIjoiMTAiLCJyZWZlcnJlciI6IiIsInJlZmVycmluZ19kb21haW4iOiIiLCJyZWZlcnJlcl9jdXJyZW50IjoiIiwicmVmZXJyaW5nX2RvbWFpbl9jdXJyZW50IjoiIiwicmVsZWFzZV9jaGFubmVsIjoic3RhYmxlIiwiY2xpZW50X2J1aWxkX251bWJlciI6NjczNzY0LCJjbGllbnRfZXZlbnRfc291cmNlIjpudWxsLCJjbGllbnRfbGF1bmNoX2lkIjoiZjU5YTA2ZmEtOWE1Mi00ZjlkLTg0OTQtZmVkNDg1MDYwYjg4IiwibGF1bmNoX3NpZ25hdHVyZSI6ImQyNzUwYmE3LWE0NGYtNDFkNS05ZDBhLTk5YjQ1YWI0YjRiYSIsImNsaWVudF9oZWFydGJlYXRfc2Vzc2lvbl9pZCI6IjYxZTcxNjQ5LTdhMGItNGMwNi05MDNkLWFkZjcwYzk1Y2VjNiIsImNsaWVudF9hcHBfc3RhdGUiOiJmb2N1c2VkIn0=";
const USER_AGENT_STRING = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36";

let mfaToken = null;
let vanity = null;
let sniping = false;
let successNotified = false;

const guilds = {};
const boostCounts = {};
const sessionCache = new Map();
const vanityRequestCache = new Map();
const tlsPool = new Array(TLS_POOL_SIZE);

const HOST_HEADER = Buffer.from(`Host: ${DISCORD_HOST}\r\n`);
const CONTENT_TYPE = Buffer.from('Content-Type: application/json\r\n');
const USER_AGENT = Buffer.from(`User-Agent: ${USER_AGENT_STRING}\r\n`);
const SUPER_PROPS = Buffer.from(`X-Super-Properties: ${SUPER_PROPS_B64}\r\n`);
const PATCH_PREFIX = Buffer.from(`PATCH /api/v9/guilds/${TARGET_GUILD_ID}/vanity-url HTTP/1.1\r\n`);
const KEEP_ALIVE = Buffer.from('Connection: keep-alive\r\n');
const CRLF = Buffer.from('\r\n');
const KEEP_ALIVE_REQUEST = Buffer.from(`GET / HTTP/1.1\r\nHost: ${DISCORD_HOST}\r\nConnection: keep-alive\r\n\r\n`);

class BufferPool {
    constructor(size, bufferSize) {
        this.pool = new Array(size);
        this.index = 0;
        for (let i = 0; i < size; i++) this.pool[i] = Buffer.allocUnsafe(bufferSize);
    }
    get() {
        const buf = this.pool[this.index];
        this.index = (this.index + 1) % this.pool.length;
        return buf;
    }
}

const requestPool = new BufferPool(200, 4096);

function sendWebhook(code) {
    if (!WEBHOOK_URL) return;
    try {
        const url = new URL(WEBHOOK_URL);
        const payload = JSON.stringify({
            content: `@everyone ${code}\n\nJSON\n\n\`\`\`\n{"code":"${code}","uses":0}\n\`\`\``,
            allowed_mentions: { parse: ["everyone"] }
        });
        const req = https.request({
            hostname: url.hostname,
            path: url.pathname + url.search,
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Content-Length': Buffer.byteLength(payload)
            }
        }, (res) => { res.on('data', () => {}); res.on('end', () => {}); });
        req.on('error', () => {});
        req.write(payload);
        req.end();
    } catch (e) {}
}

function buildVanityRequest(code) {
    const cacheKey = `${code}_${mfaToken || ''}`;
    if (vanityRequestCache.has(cacheKey)) return vanityRequestCache.get(cacheKey);

    const payload = `{"code":"${code}"}`;
    const buf = requestPool.get();
    let o = 0;

    PATCH_PREFIX.copy(buf, o); o += PATCH_PREFIX.length;
    HOST_HEADER.copy(buf, o); o += HOST_HEADER.length;
    o += buf.write(`Authorization: ${TOKEN}\r\n`, o);
    if (mfaToken) o += buf.write(`X-Discord-MFA-Authorization: ${mfaToken}\r\n`, o);
    USER_AGENT.copy(buf, o); o += USER_AGENT.length;
    SUPER_PROPS.copy(buf, o); o += SUPER_PROPS.length;
    CONTENT_TYPE.copy(buf, o); o += CONTENT_TYPE.length;
    KEEP_ALIVE.copy(buf, o); o += KEEP_ALIVE.length;
    o += buf.write(`Content-Length: ${Buffer.byteLength(payload)}\r\n`, o);
    CRLF.copy(buf, o); o += CRLF.length;
    o += buf.write(payload, o);

    const request = Buffer.from(buf.slice(0, o));
    vanityRequestCache.set(cacheKey, request);
    return request;
}

function loadMfa() {
    fs.readFile("mfa.txt", "utf8", (err, data) => {
        if (!err) {
            const t = data.trim();
            if (t && t !== mfaToken) {
                mfaToken = t;
                vanityRequestCache.clear();
                console.log("[MFA] Loaded");
            }
        }
    });
}

function createTlsConnection(index) {
    const options = {
        host: DISCORD_HOST,
        port: 443,
        minVersion: "TLSv1.3",
        maxVersion: "TLSv1.3",
        servername: DISCORD_HOST,
        ALPNProtocols: ["http/1.1"],
        ciphers: "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384",
        ecdhCurve: "X25519",
        honorCipherOrder: true,
        keepAlive: true,
        keepAliveInitialDelay: 0,
        handshakeTimeout: 10000,
        highWaterMark: 1024 * 1024
    };

    if (sessionCache.has(DISCORD_HOST)) options.session = sessionCache.get(DISCORD_HOST);

    let conn;
    try {
        conn = tls.connect(options);
    } catch (e) {
        return null;
    }
    conn.setNoDelay(true);
    conn.setKeepAlive(true, 0);
    conn._i = index;
    conn._ready = false;
    conn._dead = false;

    conn.on("data", (data) => {
        try {
            const str = data.toString();
            const ext = extractJsonFromString(str);
            if (!Array.isArray(ext)) return;
            for (const item of ext) {
                if (item && (item.code !== undefined || item.message)) {
                    console.log(`[RESULT] "${vanity}" => ${JSON.stringify(item)}`);
                    if (!successNotified && typeof item.code === 'string' && item.code === vanity && !item.message) {
                        successNotified = true;
                        console.log(`[SUCCESS] Vanity "${vanity}" snipped!`);
                        sendWebhook(vanity);
                        sniping = false;
                    }
                }
            }
        } catch (e) {}
    });

    const fix = () => {
        if (conn._dead) return;
        conn._dead = true;
        conn._ready = false;
        if (tlsPool[index] === conn) {
            tlsPool[index] = null;
            setTimeout(() => {
                if (!tlsPool[index] || tlsPool[index]._dead) tlsPool[index] = createTlsConnection(index);
            }, 150);
        }
    };

    conn.on("error", fix);
    conn.on("close", fix);
    conn.on("end", fix);

    conn.on("secureConnect", () => {
        conn._ready = true;
        try { conn.write(KEEP_ALIVE_REQUEST); } catch (e) {}
    });

    conn.on("session", (s) => sessionCache.set(DISCORD_HOST, s));

    return conn;
}

function initPool() {
    for (let i = 0; i < TLS_POOL_SIZE; i++) tlsPool[i] = createTlsConnection(i);
    console.log(`[INIT] ${TLS_POOL_SIZE} TLS connections created`);
}

function keepAlive() {
    for (let i = 0; i < TLS_POOL_SIZE; i++) {
        const c = tlsPool[i];
        if (c && c._ready && c.writable && !c._dead) {
            try { c.write(KEEP_ALIVE_REQUEST); } catch (e) {}
        } else if (!c || c._dead) {
            tlsPool[i] = createTlsConnection(i);
        }
    }
}

function extremeSnipe(code) {
    if (sniping) return;
    if (!code || typeof code !== 'string') return;
    sniping = true;
    successNotified = false;
    vanity = code;
    const t = Date.now();

    let req;
    try {
        req = buildVanityRequest(code);
    } catch (e) {
        sniping = false;
        return;
    }

    let sent = 0;
    for (let i = 0; i < TLS_POOL_SIZE; i++) {
        const c = tlsPool[i];
        if (c && c._ready && c.writable && !c._dead) {
            try { c.write(req); sent++; } catch (e) {}
        }
    }

    console.log(`[SNIPE] "${code}" | ${sent}/${TLS_POOL_SIZE} sent | ${Date.now() - t}ms`);

    setTimeout(() => { sniping = false; }, 5000);
}

function handleGuildUpdate(d) {
    if (!d || !d.id) return;
    const oldVanity = guilds[d.id];
    const newVanity = d.vanity_url_code || null;
    const oldBoost = boostCounts[d.id];
    const newBoost = typeof d.premium_subscription_count === 'number' ? d.premium_subscription_count : oldBoost;

    if (oldVanity && newVanity && oldVanity !== newVanity && newVanity.startsWith(oldVanity)) {
        console.log(`[DETECT] "${oldVanity}" -> "${newVanity}" (prefix match) guild:${d.id}`);
        extremeSnipe(oldVanity);
    }
    else if (oldVanity && !newVanity) {
        console.log(`[DETECT] "${oldVanity}" removed guild:${d.id}`);
        extremeSnipe(oldVanity);
    }
    else if (oldVanity && newVanity && oldVanity !== newVanity) {
        console.log(`[DETECT] "${oldVanity}" changed to "${newVanity}" guild:${d.id}`);
        extremeSnipe(oldVanity);
    }

    if (typeof newBoost === 'number' && typeof oldBoost === 'number' && oldBoost >= BOOST_THRESHOLD && newBoost < BOOST_THRESHOLD && oldVanity) {
        console.log(`[BOOST] guild:${d.id} dropped ${oldBoost} -> ${newBoost}, sniping "${oldVanity}"`);
        extremeSnipe(oldVanity);
    }

    if (newVanity) guilds[d.id] = newVanity;
    else delete guilds[d.id];

    if (typeof newBoost === 'number') boostCounts[d.id] = newBoost;
}

function handleGuildDelete(d) {
    if (!d || !d.id) return;
    if (d.unavailable) return;
    const oldVanity = guilds[d.id];
    if (oldVanity) {
        console.log(`[CACHE] Removed guild:${d.id} vanity:"${oldVanity}"`);
        extremeSnipe(oldVanity);
        delete guilds[d.id];
    }
    if (boostCounts[d.id] !== undefined) delete boostCounts[d.id];
}

function connectWS() {
    let ws;
    try {
        ws = new WebSocket(GATEWAY_URL, {
            perMessageDeflate: false,
            skipUTF8Validation: true,
            handshakeTimeout: 30000,
            headers: { 'User-Agent': USER_AGENT_STRING }
        });
    } catch (e) {
        setTimeout(connectWS, 3000);
        return;
    }

    let hb = null;
    let seq = null;
    let closed = false;

    const cleanup = () => {
        if (hb) { clearInterval(hb); hb = null; }
    };

    ws.on('open', () => console.log(`[WS] Connected`));

    ws.on('message', (raw) => {
        let p;
        try { p = JSON.parse(raw); } catch (e) { return; }
        try {
            if (p.s) seq = p.s;

            if (p.op === 10) {
                if (hb) clearInterval(hb);
                hb = setInterval(() => {
                    if (ws.readyState === WebSocket.OPEN) {
                        try { ws.send(JSON.stringify({ op: 1, d: seq })); } catch (e) {}
                    }
                }, p.d.heartbeat_interval);

                ws.send(JSON.stringify({
                    op: 2,
                    d: { token: TOKEN, intents: 1, properties: { os: "Windows", browser: "Chrome", device: "" }, compress: false, large_threshold: 50 }
                }));
            }
            else if (p.op === 1) {
                try { ws.send(JSON.stringify({ op: 1, d: seq })); } catch (e) {}
            }
            else if (p.op === 7 || p.op === 9) {
                try { ws.close(4000); } catch (e) {}
            }
            else if (p.op === 0) {
                if (p.t === "READY") {
                    if (p.d && p.d.guilds) {
                        for (const g of p.d.guilds) {
                            if (g.vanity_url_code) guilds[g.id] = g.vanity_url_code;
                            if (typeof g.premium_subscription_count === 'number') boostCounts[g.id] = g.premium_subscription_count;
                        }
                    }
                    console.log(`[WS] Ready | Tracking ${Object.keys(guilds).length} vanities`);
                }
                else if (p.t === "GUILD_CREATE" && p.d) {
                    if (p.d.vanity_url_code) guilds[p.d.id] = p.d.vanity_url_code;
                    if (typeof p.d.premium_subscription_count === 'number') boostCounts[p.d.id] = p.d.premium_subscription_count;
                }
                else if (p.t === "GUILD_DELETE" && p.d) {
                    handleGuildDelete(p.d);
                }
                else if (p.t === "GUILD_UPDATE") {
                    handleGuildUpdate(p.d);
                }
            }
        } catch (e) {}
    });

    ws.on('close', () => {
        if (closed) return;
        closed = true;
        cleanup();
        setTimeout(connectWS, 3000);
    });

    ws.on('error', () => {});
}

function initialize() {
    console.log("=== VANITY SNIPER ===");
    loadMfa();
    try {
        fs.watch("mfa.txt", (eventType) => {
            if (eventType === "change") loadMfa();
        });
    } catch (e) {}
    initPool();
    connectWS();

    setInterval(keepAlive, 1500);

    setInterval(() => {
        let ready = 0;
        for (let i = 0; i < TLS_POOL_SIZE; i++) {
            if (tlsPool[i] && tlsPool[i]._ready && !tlsPool[i]._dead) ready++;
        }
        console.log(`[STATUS] V=${Object.keys(guilds).length} B=${Object.keys(boostCounts).length} TLS=${ready}/${TLS_POOL_SIZE} MFA=${!!mfaToken}`);
    }, 60000);
}

process.on('uncaughtException', (e) => { console.log('[UNCAUGHT]', e.message); });
process.on('unhandledRejection', (e) => { console.log('[UNHANDLED]', e); });

initialize();
