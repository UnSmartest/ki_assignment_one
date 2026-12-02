import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAuthRoutes, hashPassword, verifyPasswordHash } from "../auth.js";

const USERNAME_RE = /^[A-Za-z0-9_-]{1,32}$/;
const SESSION_TTL_MS = 30 * 60 * 1000;

let tempDir;
let userDbPath;
let server;
let baseUrl;
let counter = 0;
const issuedSids = new Set();

function readJson(file) {
    try {
        return JSON.parse(readFileSync(file, "utf8"));
    } catch {
        return { users: [] };
    }
}

function writeJson(file, data) {
    writeFileSync(file, JSON.stringify(data, null, 2));
}

async function runPython() {
    throw new Error("Python should not be called for vault accounts");
}

async function request(path, { method = "GET", cookie, body, json } = {}) {
    const headers = {};
    if (json !== undefined) {
        headers["Content-Type"] = "application/json";
        body = JSON.stringify(json);
    } else if (body) {
        headers["Content-Type"] = "application/x-www-form-urlencoded";
    }
    if (cookie) headers.Cookie = cookie;
    const res = await fetch(`${baseUrl}${path}`, { method, headers, body, redirect: "manual" });
    const text = await res.text();
    let parsed = null;
    try { parsed = JSON.parse(text); } catch { }
    return { status: res.status, setCookie: res.headers.get("set-cookie") || "", text, json: parsed };
}

function vaultPayload(username, authKey, overrides = {}) {
    return {
        usernameText: username,
        authKey,
        publicKeyJwk: { kty: "RSA", n: "test-modulus", e: "AQAB" },
        encryptedPrivateKey: { alg: "AES-GCM", iv: "aXY=", ciphertext: "Y2lwaGVy" },
        kdf: {
            kek: { name: "PBKDF2-SHA256", iterations: 1000, salt: "a2Vr" },
            auth: { name: "PBKDF2-SHA256", iterations: 1000, salt: "YXV0aA==" }
        },
        ...overrides
    };
}

function sidOf(res) {
    const match = /sid=([^;]*)/.exec(res.setCookie);
    return match ? match[1] : "";
}

function db() {
    return readJson(userDbPath);
}

async function createAccount(label = "user") {
    const username = `${label}${++counter}`;
    const authKey = `auth-key-${username}-0123456789`;
    const res = await request("/sign-up", { method: "POST", json: vaultPayload(username, authKey) });
    expect(res.status).toBe(201);
    const sid = sidOf(res);
    expect(sid).toMatch(/^[0-9a-f]{64}$/);
    issuedSids.add(sid);
    return { username, authKey, password: authKey, sid, cookie: `sid=${sid}`, res };
}

function signIn(username, authKey) {
    return request("/sign-in", { method: "POST", json: { usernameText: username, authKey } });
}

beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "ki-auth-session-test-"));
    userDbPath = join(tempDir, "userDB.json");
    writeJson(userDbPath, { users: [] });

    const auth = createAuthRoutes({
        readJson,
        writeJson,
        runPython,
        userDbPath,
        usernameRe: USERNAME_RE
    });

    server = createServer((req, res) => {
        if (auth.handle(req, res)) return;
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Not found" }));
    });
    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
});

afterEach(async () => {
    vi.useRealTimers();
    for (const sid of issuedSids) {
        await request("/logout", { method: "POST", cookie: `sid=${sid}` });
    }
    issuedSids.clear();
});

afterAll(async () => {
    try {
        if (server) {
            server.closeAllConnections?.();
            await new Promise(resolve => server.close(resolve));
        }
    } finally {
        if (tempDir) rmSync(tempDir, { recursive: true, force: true });
    }
});

describe("password hashing", () => {
    it("hashes with scrypt and a fresh random salt", () => {
        const first = hashPassword("correct horse battery staple");
        const second = hashPassword("correct horse battery staple");
        const parts = first.split("$");
        expect(parts).toHaveLength(3);
        expect(parts[0]).toBe("scrypt");
        expect(Buffer.from(parts[1], "base64")).toHaveLength(16);
        expect(Buffer.from(parts[2], "base64")).toHaveLength(32);
        expect(first).not.toBe(second);
    });

    it("verifies the correct password", () => {
        expect(verifyPasswordHash(hashPassword("pw123"), "pw123")).toBe(true);
    });

    it("rejects wrong passwords and malformed hashes", () => {
        const stored = hashPassword("pw123");
        expect(verifyPasswordHash(stored, "wrong")).toBe(false);
        expect(verifyPasswordHash("not-a-hash", "pw123")).toBe(false);
    });
});

describe("POST /sign-up", () => {
    it("creates a vault user without storing plaintext secrets", async () => {
        const account = await createAccount("alice");
        expect(account.res.json).toEqual({ success: true });
        const user = db().users.find(u => u.usernameText === account.username);
        expect(user).toBeDefined();
        expect(user.passwordHash).toMatch(/^scrypt\$/);
        expect(user.publicKeyJwk.kty).toBe("RSA");
        expect(user.encryptedPrivateKey.alg).toBe("AES-GCM");
        expect(user.vaultVersion).toBe(1);
        expect(JSON.stringify(user)).not.toContain(account.authKey);
        expect(user.passwordText).toBeUndefined();
        expect(user.passwordEnc).toBeUndefined();
    });

    it("sets an HttpOnly SameSite=Strict session cookie", async () => {
        const account = await createAccount("cookie");
        const cookie = account.res.setCookie;
        expect(cookie).toContain(`sid=${account.sid}`);
        expect(cookie).toContain("HttpOnly");
        expect(cookie).toContain("SameSite=Strict");
        expect(cookie).toContain("Path=/");
        expect(cookie).toContain(`Max-Age=${SESSION_TTL_MS / 1000}`);
    });

    it("rejects an invalid username with 400 and stores no user", async () => {
        const before = db().users.length;
        const res = await request("/sign-up", {
            method: "POST",
            json: vaultPayload("bad name!", "auth-key-0123456789")
        });
        expect(res.status).toBe(400);
        expect(db().users).toHaveLength(before);
    });

    it("rejects incomplete vault data with 400", async () => {
        const username = `novault${++counter}`;
        const res = await request("/sign-up", {
            method: "POST",
            json: { usernameText: username, authKey: "auth-key-0123456789" }
        });
        expect(res.status).toBe(400);
        expect(db().users.some(u => u.usernameText === username)).toBe(false);
    });

    it("rejects a duplicate username with 409", async () => {
        const account = await createAccount("dupe");
        const res = await request("/sign-up", {
            method: "POST",
            json: vaultPayload(account.username, "another-auth-key-012345")
        });
        expect(res.status).toBe(409);
        expect(res.json).toEqual({ error: "Username already exists" });
        expect(db().users.filter(u => u.usernameText === account.username)).toHaveLength(1);
    });
});

describe("GET /auth-params and /vault", () => {
    it("returns the auth KDF for a vault user", async () => {
        const account = await createAccount("params");
        const res = await request(`/auth-params?username=${account.username}`);
        expect(res.status).toBe(200);
        expect(res.json.exists).toBe(true);
        expect(res.json.legacy).toBe(false);
        expect(res.json.kdf.auth.salt).toBe("YXV0aA==");
    });

    it("returns only the KEK KDF and encrypted private key from /vault", async () => {
        const account = await createAccount("vault");
        const res = await request("/vault", { cookie: account.cookie });
        expect(res.status).toBe(200);
        expect(res.json.username).toBe(account.username);
        expect(res.json.publicKeyJwk.kty).toBe("RSA");
        expect(res.json.encryptedPrivateKey.alg).toBe("AES-GCM");
        expect(res.json.kdf.kek.salt).toBe("a2Vr");
        expect(res.json.kdf.auth).toBeUndefined();
        expect(JSON.stringify(res.json)).not.toContain(account.authKey);
    });

    it("reports a legacy user without a vault and returns 409 from /vault", async () => {
        const username = `legacy${++counter}`;
        const data = db();
        data.users.push({
            usernameText: username,
            passwordHash: hashPassword("legacy-password"),
            publickey: "legacy-public-key"
        });
        writeJson(userDbPath, data);

        const params = await request(`/auth-params?username=${username}`);
        expect(params.json.legacy).toBe(true);
        expect(params.json.kdf).toBeNull();

        const signedIn = await request("/sign-in", {
            method: "POST",
            json: { usernameText: username, passwordText: "legacy-password" }
        });
        expect(signedIn.status).toBe(200);
        expect(signedIn.json.needsMigration).toBe(true);
        const sid = sidOf(signedIn);
        issuedSids.add(sid);

        const vault = await request("/vault", { cookie: `sid=${sid}` });
        expect(vault.status).toBe(409);
        expect(vault.json.needsMigration).toBe(true);
    });
});

describe("POST /sign-in", () => {
    it("returns 200 and a session cookie for the correct authKey", async () => {
        const account = await createAccount("signin");
        const res = await signIn(account.username, account.authKey);
        expect(res.status).toBe(200);
        expect(res.json).toEqual({ success: true, needsMigration: false });
        const sid = sidOf(res);
        expect(sid).toMatch(/^[0-9a-f]{64}$/);
        issuedSids.add(sid);
    });

    it("returns a generic 401 for a wrong authKey", async () => {
        const account = await createAccount("wrongpw");
        const res = await signIn(account.username, "definitely-wrong-auth-key");
        expect(res.status).toBe(401);
        expect(res.json).toEqual({ error: "Invalid username or password" });
        expect(res.setCookie).toBe("");
    });

    it("returns 401 for an unknown user without creating one", async () => {
        const username = `ghost${++counter}`;
        const before = db().users.length;
        const res = await signIn(username, "whatever-auth-key-012345");
        expect(res.status).toBe(401);
        expect(res.json).toEqual({ error: "Invalid username or password" });
        expect(db().users).toHaveLength(before);
    });

    it("issues a different session id on every successful login", async () => {
        const account = await createAccount("fresh");
        const first = await signIn(account.username, account.authKey);
        const second = await signIn(account.username, account.authKey);
        const firstSid = sidOf(first);
        const secondSid = sidOf(second);
        issuedSids.add(firstSid);
        issuedSids.add(secondSid);
        expect(firstSid).toMatch(/^[0-9a-f]{64}$/);
        expect(secondSid).toMatch(/^[0-9a-f]{64}$/);
        expect(secondSid).not.toBe(firstSid);
    });
});

describe("GET /me", () => {
    it("returns 401 when no cookie is sent", async () => {
        const res = await request("/me");
        expect(res.status).toBe(401);
        expect(res.json).toEqual({ error: "Not authenticated" });
    });

    it("returns the logged-in username with a valid session", async () => {
        const account = await createAccount("me");
        const res = await request("/me", { cookie: account.cookie });
        expect(res.status).toBe(200);
        expect(res.json).toEqual({ username: account.username });
    });

    it("rejects a forged sid cookie", async () => {
        const res = await request("/me", { cookie: `sid=${"f".repeat(64)}` });
        expect(res.status).toBe(401);
        expect(res.json).toEqual({ error: "Not authenticated" });
    });

    it("slides the session TTL on each authenticated request", async () => {
        const start = new Date("2026-01-01T00:00:00Z").getTime();
        vi.useFakeTimers({ toFake: ["Date"] });
        vi.setSystemTime(start);
        const account = await createAccount("slide");
        vi.setSystemTime(start + 20 * 60 * 1000);
        expect((await request("/me", { cookie: account.cookie })).status).toBe(200);
        vi.setSystemTime(start + 45 * 60 * 1000);
        expect((await request("/me", { cookie: account.cookie })).status).toBe(200);
        vi.setSystemTime(start + 76 * 60 * 1000);
        expect((await request("/me", { cookie: account.cookie })).status).toBe(401);
    });

    it("rejects a session after its 30 minute TTL", async () => {
        const start = new Date("2026-02-01T00:00:00Z").getTime();
        vi.useFakeTimers({ toFake: ["Date"] });
        vi.setSystemTime(start);
        const account = await createAccount("expire");
        vi.setSystemTime(start + SESSION_TTL_MS + 1000);
        const res = await request("/me", { cookie: account.cookie });
        expect(res.status).toBe(401);
        expect(res.json).toEqual({ error: "Not authenticated" });
    });
});

describe("POST /logout", () => {
    it("clears the cookie and invalidates that session", async () => {
        const account = await createAccount("logout");
        expect((await request("/me", { cookie: account.cookie })).status).toBe(200);
        const res = await request("/logout", { method: "POST", cookie: account.cookie });
        expect(res.status).toBe(200);
        expect(res.json).toEqual({ success: true });
        expect(res.setCookie).toContain("sid=;");
        expect(res.setCookie).toContain("Max-Age=0");
        expect((await request("/me", { cookie: account.cookie })).status).toBe(401);
        issuedSids.delete(account.sid);
    });

    it("is safe with no cookie and only logs out the presented session", async () => {
        const first = await createAccount("logouta");
        const second = await createAccount("logoutb");
        const anonymous = await request("/logout", { method: "POST" });
        expect(anonymous.status).toBe(200);
        expect(anonymous.json).toEqual({ success: true });
        const out = await request("/logout", { method: "POST", cookie: first.cookie });
        expect(out.status).toBe(200);
        expect((await request("/me", { cookie: first.cookie })).status).toBe(401);
        expect((await request("/me", { cookie: second.cookie })).status).toBe(200);
        issuedSids.delete(first.sid);
    });
});

describe("login throttling", () => {
    it("locks an account after five failed sign-in attempts", async () => {
        const account = await createAccount("locked");
        for (let attempt = 0; attempt < 5; attempt++) {
            const res = await signIn(account.username, "wrong-password");
            expect(res.status).toBe(401);
        }
        const blocked = await signIn(account.username, account.authKey);
        expect(blocked.status).toBe(429);
        expect(blocked.json).toEqual({ error: "Too many attempts. Try again later." });
    });
});
