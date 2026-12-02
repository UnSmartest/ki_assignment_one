// these are authentication utilities for server.js that implements:
// - password hashing (scrypt + per-user random salt)
// - server-side sessions (random ID in an HttpOnly cookie)
// - login throttling
// - routes: POST /sign-up, POST /sign-in, POST /logout, GET /me

import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";

// ---------------------------------------------------------------- passwords
export function hashPassword(password) {
    const salt = randomBytes(16);
    const hash = scryptSync(password, salt, 32);
    return `scrypt$${salt.toString("base64")}$${hash.toString("base64")}`;
}

export function verifyPasswordHash(stored, password) {
    const [alg, saltB64, hashB64] = String(stored).split("$");
    if (alg !== "scrypt" || !saltB64 || !hashB64) return false;
    const expected = Buffer.from(hashB64, "base64");
    const actual = scryptSync(password, Buffer.from(saltB64, "base64"), expected.length);
    return timingSafeEqual(actual, expected);
}

// Used for unknown usernames so "no such user" and "wrong password" take the same time
const DUMMY_HASH = hashPassword("dummy-password");

// SESSIONS
const SESSION_COOKIE = "sid";
const SESSION_TTL_MS = 30 * 60 * 1000; // 30 min, renewed on every request
const sessions = new Map(); // session id -> { username, expires }

function createSession(username) {
    const sid = randomBytes(32).toString("hex"); // 256 random bits
    sessions.set(sid, { username, expires: Date.now() + SESSION_TTL_MS });
    return sid;
}

function parseCookies(req) {
    const out = {};
    for (const part of (req.headers.cookie || "").split(";")) {
        const i = part.indexOf("=");
        if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
    }
    return out;
}

function setSessionCookie(res, value, maxAgeSec = SESSION_TTL_MS / 1000) {
    res.setHeader("Set-Cookie",
        `${SESSION_COOKIE}=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSec}`);
}

export function getSessionUser(req) {
    const sid = parseCookies(req)[SESSION_COOKIE];
    const s = sid && sessions.get(sid);
    if (!s) return null;
    if (s.expires < Date.now()) { sessions.delete(sid); return null; }
    s.expires = Date.now() + SESSION_TTL_MS;
    return s.username;
}

// Returns the logged-in username
export function requireAuth(req, res) {
    const user = getSessionUser(req);
    if (!user) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Not authenticated" }));
        return null;
    }
    return user;
}

// LOGIN THROTTLING
const MAX_FAILS = 5;
const LOCK_MS = 15 * 60 * 1000;
const fails = new Map();

setInterval(() => {
    const now = Date.now();
    for (const [sid, s] of sessions) if (s.expires < now) sessions.delete(sid);
    for (const [k, f] of fails) if (f.until && f.until < now) fails.delete(k);
}, 60 * 1000).unref();

// ROUTES
export function createAuthRoutes({ readJson, writeJson, runPython, userDbPath, usernameRe }) {
    const send = (res, code, obj) => {
        res.writeHead(code, { "Content-Type": "application/json" });
        res.end(JSON.stringify(obj));
    };

    const withBody = (req, res, onBody) => {
        let body = "", tooBig = false;
        req.on("data", chunk => {
            body += chunk;
            if (body.length > 10_000 && !tooBig) {
                tooBig = true;
                send(res, 413, { error: "Body too large" });
                req.destroy();
            }
        });
        req.on("end", async () => {
            if (tooBig) return;
            try { await onBody(body); }
            catch (e) {
                console.error(`[AUTH ERR]: ${e.message}`);
                if (!res.headersSent) send(res, 500, { error: "Request failed" });
            }
        });
    };

    const hasUser = (db, name) => (db.users || []).some(u => u.usernameText === name);

    function parseBody(req, body) {
        const type = String(req.headers["content-type"] || "");
        if (type.includes("application/json")) return JSON.parse(body || "{}");
        return Object.fromEntries(new URLSearchParams(body));
    }

    function validSigning(payload) {
        const enc = payload.encryptedSigningPrivateKey;
        if (!enc && !payload.signingPublicKeyJwk && !payload.signingCertDer) return true;
        return payload.signingPublicKeyJwk?.kty === "RSA" &&
            typeof payload.signingCertDer === "string" &&
            payload.signingCertDer.length > 100 &&
            enc?.alg === "AES-GCM" &&
            typeof enc.iv === "string" &&
            typeof enc.ciphertext === "string";
    }

    function validVault(payload) {
        const kdf = payload.kdf || {};
        const enc = payload.encryptedPrivateKey || {};
        return payload.publicKeyJwk &&
            payload.publicKeyJwk.kty === "RSA" &&
            typeof payload.authKey === "string" &&
            payload.authKey.length >= 20 &&
            typeof enc.iv === "string" &&
            typeof enc.ciphertext === "string" &&
            enc.alg === "AES-GCM" &&
            kdf.kek && typeof kdf.kek.salt === "string" && Number(kdf.kek.iterations) >= 1000 &&
            kdf.auth && typeof kdf.auth.salt === "string" && Number(kdf.auth.iterations) >= 1000 &&
            validSigning(payload);
    }

    async function signUp(body, req, res) {
        const payload = parseBody(req, body);
        const usernameText = payload.usernameText || "";

        if (!usernameRe.test(usernameText) || !validVault(payload)) {
            return send(res, 400, { error: "Username or vault data is invalid" });
        }
        const db = readJson(userDbPath);
        if (hasUser(db, usernameText)) {
            return send(res, 409, { error: "Username already exists" });
        }

        if (!db.users) db.users = [];
        const user = {
            usernameText,
            passwordHash: hashPassword(payload.authKey),
            publicKeyJwk: payload.publicKeyJwk,
            encryptedPrivateKey: payload.encryptedPrivateKey,
            kdf: payload.kdf,
            vaultVersion: 1,
            createdAt: new Date().toISOString()
        };
        if (payload.signingPublicKeyJwk) {
            user.signingPublicKeyJwk = payload.signingPublicKeyJwk;
            user.signingCertDer = payload.signingCertDer;
            user.encryptedSigningPrivateKey = payload.encryptedSigningPrivateKey;
            user.signingVersion = 1;
        }
        db.users.push(user);
        writeJson(userDbPath, db);

        setSessionCookie(res, createSession(usernameText));
        send(res, 201, { success: true });
    }

    async function signIn(body, req, res) {
        const payload = parseBody(req, body);
        const usernameText = payload.usernameText || "";
        const authKey = typeof payload.authKey === "string" ? payload.authKey : "";
        const passwordText = typeof payload.passwordText === "string" ? payload.passwordText : "";

        const key = `${req.socket.remoteAddress}|${usernameText}`;
        const f = fails.get(key);
        if (f && f.until && f.until > Date.now()) {
            return send(res, 429, { error: "Too many attempts. Try again later." });
        }
        const bad = () => {
            const cur = fails.get(key) || { count: 0, until: 0 };
            cur.count += 1;
            if (cur.count >= MAX_FAILS) { cur.until = Date.now() + LOCK_MS; cur.count = 0; }
            fails.set(key, cur);
            send(res, 401, { error: "Invalid username or password" });  
        };

        const db = readJson(userDbPath);
        const user = (db.users || []).find(u => u.usernameText === usernameText);
        if (!user) {
            verifyPasswordHash(DUMMY_HASH, authKey || passwordText);
            return bad();
        }

        const isVaultUser = Boolean(user.encryptedPrivateKey);
        let ok = false;

        if (isVaultUser) {
            if (!authKey) return bad();
            ok = verifyPasswordHash(user.passwordHash, authKey);
        } else if (user.passwordHash) {
            if (!passwordText) return bad();
            ok = verifyPasswordHash(user.passwordHash, passwordText);
        } else if (user.passwordEnc) {
            if (!passwordText) return bad();
            const out = await runPython(
                ["py_files/crypto_user.py", "check_password", usernameText, user.passwordEnc], passwordText);
            ok = out.trim() === "OK";
            if (ok) {
                user.passwordHash = hashPassword(passwordText);
                delete user.passwordEnc;
                writeJson(userDbPath, db);
            }
        }

        if (!ok) return bad();

        fails.delete(key);
        setSessionCookie(res, createSession(usernameText));
        send(res, 200, { success: true, needsMigration: !isVaultUser });
    }

    function handle(req, res) {
        if (req.method === "GET" && req.url.startsWith("/auth-params")) {
            const url = new URL(req.url, "http://localhost");
            const usernameText = url.searchParams.get("username") || "";
            const user = (readJson(userDbPath).users || []).find(u => u.usernameText === usernameText);
            if (!user) {
                send(res, 200, { exists: false });
                return true;
            }
            const legacy = !user.encryptedPrivateKey;
            send(res, 200, {
                exists: true,
                legacy,
                kdf: legacy ? null : { auth: user.kdf.auth }
            });
            return true;
        }
        if (req.method === "GET" && req.url === "/vault") {
            const me = requireAuth(req, res);
            if (!me) return true;
            const user = (readJson(userDbPath).users || []).find(u => u.usernameText === me);
            if (!user || !user.encryptedPrivateKey) {
                send(res, 409, { error: "Vault is not set up", needsMigration: true });
                return true;
            }
            const vault = {
                username: me,
                vaultVersion: user.vaultVersion || 1,
                publicKeyJwk: user.publicKeyJwk,
                encryptedPrivateKey: user.encryptedPrivateKey,
                kdf: { kek: user.kdf.kek }
            };
            if (user.signingPublicKeyJwk) {
                vault.signingPublicKeyJwk = user.signingPublicKeyJwk;
                vault.signingCertDer = user.signingCertDer;
                vault.encryptedSigningPrivateKey = user.encryptedSigningPrivateKey;
                vault.signingVersion = user.signingVersion || 1;
            }
            send(res, 200, vault);
            return true;
        }
        if (req.method === "GET" && req.url === "/me") {
            const me = requireAuth(req, res);
            if (me) send(res, 200, { username: me });
            return true;
        }
        if (req.method === "POST" && req.url === "/logout") {
            const sid = parseCookies(req)[SESSION_COOKIE];
            if (sid) sessions.delete(sid);
            setSessionCookie(res, "", 0);
            send(res, 200, { success: true });
            return true;
        }
        if (req.method === "POST" && req.url === "/sign-up") {
            withBody(req, res, body => signUp(body, req, res));
            return true;
        }
        if (req.method === "POST" && req.url === "/sign-in") {
            withBody(req, res, body => signIn(body, req, res));
            return true;
        }
        return false;
    }

    return { handle };
}
