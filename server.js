import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import Busboy from "busboy";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { createAuthRoutes, requireAuth, getSessionUser, hashPassword } from "./auth.js";
import { migrateLegacyUser } from "./migration.js";
import { mimeForFilename } from "./serverCrypto.js";

const userDbPath = "./data/userDB.json";
const viewRequestsPath = "./data/viewRequests.json";
const sectionsPath = "./data/sections.json";
const filesPath = "./data/files.json";
const transfersPath = "./data/transfers.json";

const signUpPath = "./pages/sign-up.html";
const testPath = "./pages/test.html";
const signInPath = "./pages/sign-in.html";
const documentPath = "./pages/document-upload.html";
const cryptoClientPath = "./pages/crypto-client.js";
const keyStorePath = "./pages/key-store.js";
const pdfSignPath = "./pages/pdf-sign.js";
const pdfLibPath = "./node_modules/pdf-lib/dist/pdf-lib.min.js";

const userUploadsFolder = "./user_uploads";
const encryptedFolder = "./encrypted";
const filesFolder = "./encrypted/files";
const transfersFolder = "./encrypted/transfers";
const stylepath = "./pages/style.css";
const SECTIONS = ["personal", "academic", "parent", "documents"];

function ensurePrivateDir(dir) {
    fs.mkdirSync(dir, { recursive: true });
    try { fs.chmodSync(dir, 0o700); } catch { }
}

function securePrivateFile(file) {
    try {
        if (fs.existsSync(file)) fs.chmodSync(file, 0o600);
    } catch { }
}

ensurePrivateDir("./data");
ensurePrivateDir("./data/key");
ensurePrivateDir("./user_uploads");
ensurePrivateDir("./encrypted");
ensurePrivateDir("./encrypted/AES");
ensurePrivateDir("./encrypted/DES");
ensurePrivateDir("./encrypted/RC4");
ensurePrivateDir(filesFolder);
ensurePrivateDir(transfersFolder);

if (!fs.existsSync(userDbPath)) {
    fs.writeFileSync(userDbPath, JSON.stringify({ users: [] }, null, 2));
}
if (!fs.existsSync(viewRequestsPath)) {
    fs.writeFileSync(viewRequestsPath, JSON.stringify({ requests: [] }, null, 2));
}
if (!fs.existsSync(sectionsPath)) {
    fs.writeFileSync(sectionsPath, JSON.stringify({ sections: {} }, null, 2));
}
if (!fs.existsSync(filesPath)) {
    fs.writeFileSync(filesPath, JSON.stringify({ files: [] }, null, 2));
}
if (!fs.existsSync(transfersPath)) {
    fs.writeFileSync(transfersPath, JSON.stringify({ transfers: [] }, null, 2));
}

function hardenDataPermissions() {
    for (const dir of ["./data", "./data/key", "./user_uploads", "./encrypted", "./encrypted/AES", "./encrypted/DES", "./encrypted/RC4", filesFolder, transfersFolder]) {
        try { fs.chmodSync(dir, 0o700); } catch { }
    }
    for (const file of [userDbPath, viewRequestsPath, sectionsPath, filesPath, transfersPath]) {
        securePrivateFile(file);
    }
    for (const dir of ["./data/key", "./data", filesFolder, transfersFolder]) {
        if (!fs.existsSync(dir)) continue;
        for (const name of fs.readdirSync(dir)) {
            const target = path.join(dir, name);
            try {
                if (fs.statSync(target).isFile()) fs.chmodSync(target, 0o600);
            } catch { }
        }
    }
}

function readJson(file) {
    try {
        return JSON.parse(fs.readFileSync(file, "utf-8"));
    } catch {
        return file === userDbPath ? { users: [] } : {};
    }
}

function writeJson(file, data) {
    fs.writeFileSync(file, JSON.stringify(data, null, 2));
    securePrivateFile(file);
}

const USERNAME_RE = /^[A-Za-z0-9_-]{1,32}$/;
const hasUser = (db, name) => (db.users || []).some(user => user.usernameText === name);

function runPython(args, input = "") {
    return new Promise((resolve, reject) => {
        const py = spawn("python", args);
        let out = "", err = "";
        py.stdout.on("data", chunk => out += chunk);
        py.stderr.on("data", chunk => err += chunk);
        py.on("error", reject);
        py.on("close", code => code === 0 ? resolve(out) : reject(new Error(err || out || `exit ${code}`)));
        py.stdin.end(input);
    });
}

{
    const db = readJson(userDbPath);
    let changed = false;
    for (const user of db.users || []) {
        if (user.passwordText === undefined) continue;
        user.passwordHash = hashPassword(user.passwordText);
        delete user.passwordText;
        changed = true;
    }
    if (changed) writeJson(userDbPath, db);
    hardenDataPermissions();
}

const auth = createAuthRoutes({
    readJson,
    writeJson,
    runPython,
    userDbPath,
    usernameRe: USERNAME_RE
});

function sendJson(res, code, value) {
    res.writeHead(code, { "Content-Type": "application/json" });
    res.end(JSON.stringify(value));
}

function readBody(req, limit = 2_000_000) {
    return new Promise((resolve, reject) => {
        let body = "";
        let tooBig = false;
        req.on("data", chunk => {
            body += chunk;
            if (body.length > limit) {
                tooBig = true;
                reject(new Error("Body too large"));
                req.destroy();
            }
        });
        req.on("end", () => {
            if (!tooBig) resolve(body);
        });
        req.on("error", reject);
    });
}

function findUser(username) {
    return (readJson(userDbPath).users || []).find(user => user.usernameText === username);
}

function validSigningPayload(payload) {
    const enc = payload?.encryptedSigningPrivateKey;
    if (!enc && !payload?.signingPublicKeyJwk && !payload?.signingCertDer) return true;
    return payload?.signingPublicKeyJwk?.kty === "RSA" &&
        typeof payload.signingCertDer === "string" &&
        payload.signingCertDer.length > 100 &&
        enc?.alg === "AES-GCM" &&
        typeof enc.iv === "string" &&
        typeof enc.ciphertext === "string";
}

function validVaultPayload(payload) {
    const kdf = payload?.kdf || {};
    const enc = payload?.encryptedPrivateKey || {};
    return payload?.publicKeyJwk?.kty === "RSA" &&
        typeof payload.authKey === "string" &&
        payload.authKey.length >= 20 &&
        enc.alg === "AES-GCM" &&
        typeof enc.iv === "string" &&
        typeof enc.ciphertext === "string" &&
        kdf.kek && typeof kdf.kek.salt === "string" && Number(kdf.kek.iterations) >= 1000 &&
        kdf.auth && typeof kdf.auth.salt === "string" && Number(kdf.auth.iterations) >= 1000 &&
        validSigningPayload(payload);
}

function findFile(fileId) {
    return (readJson(filesPath).files || []).find(file => file.id === fileId);
}

function acceptedRequestFor(me, owner) {
    return (readJson(viewRequestsPath).requests || []).find(request =>
        request.requester === me &&
        request.recipient === owner &&
        request.status === "accepted"
    );
}

function wrappedFileKeyFor(request, fileId) {
    return (request?.wrappedFileKeys || []).find(item => item.fileId === fileId);
}

function publicFileMeta(file, wrappedDek) {
    return {
        id: file.id,
        owner: file.owner,
        filename: file.filename,
        field: file.field,
        mime: file.mime,
        size: file.size,
        iv: file.iv,
        wrappedDek,
        alg: file.alg,
        version: file.version,
        signed: Boolean(file.signed),
        signature: file.signature || null
    };
}

const server = http.createServer((req, res) => {
    if (auth.handle(req, res)) return;

    if (req.method === "GET" && req.url === "/style.css") {
        res.writeHead(200, { "Content-Type": "text/css" });
        fs.createReadStream(stylepath).pipe(res);
        return;
    }
    if (req.method === "GET" && req.url === "/crypto-client.js") {
        res.writeHead(200, { "Content-Type": "text/javascript", "Cache-Control": "no-store" });
        fs.createReadStream(cryptoClientPath).pipe(res);
        return;
    }
    if (req.method === "GET" && req.url === "/key-store.js") {
        res.writeHead(200, { "Content-Type": "text/javascript", "Cache-Control": "no-store" });
        fs.createReadStream(keyStorePath).pipe(res);
        return;
    }
    if (req.method === "GET" && req.url === "/pdf-sign.js") {
        res.writeHead(200, { "Content-Type": "text/javascript", "Cache-Control": "no-store" });
        fs.createReadStream(pdfSignPath).pipe(res);
        return;
    }
    if (req.method === "GET" && req.url === "/pdf-lib.js") {
        res.writeHead(200, { "Content-Type": "text/javascript", "Cache-Control": "no-store" });
        fs.createReadStream(pdfLibPath).pipe(res);
        return;
    }
    if (req.method === "GET" && req.url.startsWith("/img/")) {
        const imagePath = "./pages" + req.url;
        res.writeHead(200, { "Content-Type": "image/jpeg" });
        fs.createReadStream(imagePath).pipe(res);
        return;
    }
    if (req.method === "GET" && req.url === "/") {
        res.writeHead(200, { "Content-Type": "text/html" });
        fs.createReadStream(signUpPath).pipe(res);
        return;
    }
    if (req.method === "GET" && req.url === "/test") {
        res.writeHead(200, { "Content-Type": "text/html" });
        fs.createReadStream(testPath).pipe(res);
        return;
    }
    if (req.method === "GET" && req.url === "/sign-in") {
        res.writeHead(200, { "Content-Type": "text/html" });
        fs.createReadStream(signInPath).pipe(res);
        return;
    }
    if (req.method === "GET" && req.url === "/document-upload") {
        if (!getSessionUser(req)) {
            res.writeHead(302, { Location: "/sign-in" });
            res.end();
            return;
        }
        res.writeHead(200, { "Content-Type": "text/html" });
        fs.createReadStream(documentPath).pipe(res);
        return;
    }
    if (req.method === "GET" && req.url === "/users") {
        const me = requireAuth(req, res);
        if (!me) return;
        const names = (readJson(userDbPath).users || []).map(user => ({
            usernameText: user.usernameText,
            publicKeyJwk: user.publicKeyJwk || null,
            signingCertDer: user.signingCertDer || null
        }));
        sendJson(res, 200, { users: names });
        return;
    }

    if (req.method === "POST" && req.url === "/migrate-vault") {
        const me = requireAuth(req, res);
        if (!me) return;
        readBody(req).then(async body => {
            try {
                const payload = JSON.parse(body);
                if (!validVaultPayload(payload)) {
                    sendJson(res, 400, { error: "Invalid vault data" });
                    return;
                }
                const user = findUser(me);
                if (!user) {
                    sendJson(res, 404, { error: "User not found" });
                    return;
                }
                if (user.encryptedPrivateKey) {
                    sendJson(res, 409, { error: "Vault already set up" });
                    return;
                }

                const migrated = await migrateLegacyUser({
                    username: me,
                    publicKeyJwk: payload.publicKeyJwk,
                    paths: {
                        dataDir: "./data",
                        sectionsPath,
                        filesPath,
                        filesDir: filesFolder,
                        encryptedDir: encryptedFolder,
                        userUploadsDir: userUploadsFolder,
                        keysDir: "./data/key",
                        viewRequestsPath
                    },
                    readJson,
                    writeJson,
                    runPython
                });

                const db = readJson(userDbPath);
                const freshUser = (db.users || []).find(item => item.usernameText === me);
                if (freshUser) {
                    freshUser.passwordHash = hashPassword(payload.authKey);
                    freshUser.publicKeyJwk = payload.publicKeyJwk;
                    freshUser.encryptedPrivateKey = payload.encryptedPrivateKey;
                    freshUser.kdf = payload.kdf;
                    freshUser.vaultVersion = 1;
                    freshUser.migratedAt = new Date().toISOString();
                    if (payload.signingPublicKeyJwk) {
                        freshUser.signingPublicKeyJwk = payload.signingPublicKeyJwk;
                        freshUser.signingCertDer = payload.signingCertDer;
                        freshUser.encryptedSigningPrivateKey = payload.encryptedSigningPrivateKey;
                        freshUser.signingVersion = 1;
                    }
                    delete freshUser.passwordEnc;
                    delete freshUser.publickey;
                    writeJson(userDbPath, db);
                }

                sendJson(res, 200, { success: true, migrated });
            } catch (error) {
                console.error(`[MIGRATE ERR]: ${error.message}`);
                sendJson(res, 500, { error: "Vault migration failed" });
            }
        }).catch(() => sendJson(res, 413, { error: "Body too large" }));
        return;
    }

    if (req.method === "POST" && req.url === "/view-requests") {
        const me = requireAuth(req, res);
        if (!me) return;
        readBody(req).then(body => {
            try {
                const payload = JSON.parse(body);
                const recipient = payload.recipient;
                if (!recipient || !USERNAME_RE.test(recipient)) {
                    sendJson(res, 400, { error: "Invalid usernames" });
                    return;
                }
                if (me === recipient) {
                    sendJson(res, 400, { error: "how did u request ur own documents" });
                    return;
                }

                const userDB = readJson(userDbPath);
                if (!hasUser(userDB, me) || !hasUser(userDB, recipient)) {
                    sendJson(res, 404, { error: "User not found" });
                    return;
                }

                const requestDB = readJson(viewRequestsPath);
                if (!Array.isArray(requestDB.requests)) requestDB.requests = [];
                const alreadyRequested = requestDB.requests.some(request =>
                    request.requester === me &&
                    request.recipient === recipient &&
                    (request.status === "pending" || request.status === "accepted")
                );
                if (alreadyRequested) {
                    sendJson(res, 409, { error: "Request already exist" });
                    return;
                }

                const newRequest = {
                    id: randomUUID(),
                    requester: me,
                    recipient,
                    status: "pending"
                };
                requestDB.requests.push(newRequest);
                writeJson(viewRequestsPath, requestDB);
                sendJson(res, 201, { success: true, request: newRequest });
            } catch {
                sendJson(res, 400, { error: "Invalid request body" });
            }
        }).catch(() => sendJson(res, 413, { error: "Body too large" }));
        return;
    }

    if (req.method === "GET" && req.url.startsWith("/view-requests")) {
        const me = requireAuth(req, res);
        if (!me) return;
        if (!hasUser(readJson(userDbPath), me)) {
            sendJson(res, 404, { error: "User not found" });
            return;
        }

        const userDB = readJson(userDbPath);
        const incoming = (readJson(viewRequestsPath).requests || [])
            .filter(request => request.recipient === me)
            .map(request => {
                const { keyForStorage, keyForRecipient, wrappedFileKeys, ...safe } = request;
                const requester = (userDB.users || []).find(user => user.usernameText === request.requester);
                return {
                    ...safe,
                    requesterPublicKey: requester?.publicKeyJwk || null,
                    requesterLegacy: !requester?.publicKeyJwk
                };
            });
        sendJson(res, 200, { requests: incoming });
        return;
    }

    if (req.method === "POST" && req.url === "/accept-view-request") {
        const me = requireAuth(req, res);
        if (!me) return;
        readBody(req).then(body => {
            try {
                const payload = JSON.parse(body);
                const { requestID, wrappedFileKeys } = payload;
                if (!requestID || !Array.isArray(wrappedFileKeys)) {
                    sendJson(res, 400, { error: "Invalid request data" });
                    return;
                }

                const requestDB = readJson(viewRequestsPath);
                const request = (requestDB.requests || []).find(item => item.id === requestID && item.recipient === me);
                if (!request) {
                    sendJson(res, 404, { error: "Request not found" });
                    return;
                }
                if (request.status !== "pending") {
                    sendJson(res, 409, { error: "Request is no longer pending" });
                    return;
                }

                const ownerFiles = (readJson(filesPath).files || []).filter(file => file.owner === me);
                const cleanKeys = [];
                const seen = new Set();
                for (const item of wrappedFileKeys) {
                    if (!item || typeof item.fileId !== "string" || typeof item.wrappedDek !== "string") {
                        sendJson(res, 400, { error: "Invalid wrapped key" });
                        return;
                    }
                    if (seen.has(item.fileId) || !ownerFiles.some(file => file.id === item.fileId)) {
                        sendJson(res, 400, { error: "Invalid file reference" });
                        return;
                    }
                    seen.add(item.fileId);
                    cleanKeys.push({
                        fileId: item.fileId,
                        wrappedDek: item.wrappedDek,
                        alg: "RSA-OAEP-SHA256"
                    });
                }
                if (cleanKeys.length !== ownerFiles.length) {
                    sendJson(res, 400, { error: "All owner files must be wrapped for the requester" });
                    return;
                }

                request.status = "accepted";
                request.wrappedFileKeys = cleanKeys;
                request.acceptedAt = new Date().toISOString();
                delete request.keyForRecipient;
                delete request.keyForStorage;
                writeJson(viewRequestsPath, requestDB);
                sendJson(res, 200, { success: true, message: "Request accepted" });
            } catch {
                sendJson(res, 400, { error: "Invalid request body" });
            }
        }).catch(() => sendJson(res, 413, { error: "Body too large" }));
        return;
    }

    if (req.method === "POST" && req.url === "/deny-view-request") {
        const me = requireAuth(req, res);
        if (!me) return;
        readBody(req).then(body => {
            try {
                const { requestID } = JSON.parse(body);
                if (!requestID) {
                    sendJson(res, 400, { error: "Invalid request data" });
                    return;
                }
                const requestDB = readJson(viewRequestsPath);
                const index = (requestDB.requests || []).findIndex(item => item.id === requestID && item.recipient === me);
                if (index === -1) {
                    sendJson(res, 404, { error: "Request not found" });
                    return;
                }
                if (requestDB.requests[index].status !== "pending") {
                    sendJson(res, 409, { error: "Request is no longer pending" });
                    return;
                }
                requestDB.requests.splice(index, 1);
                writeJson(viewRequestsPath, requestDB);
                sendJson(res, 200, { success: true, message: "Request denied" });
            } catch {
                sendJson(res, 400, { error: "Invalid request body" });
            }
        }).catch(() => sendJson(res, 413, { error: "Body too large" }));
        return;
    }

    if (req.method === "GET" && req.url.startsWith("/shared-keys")) {
        const me = requireAuth(req, res);
        if (!me) return;
        const files = readJson(filesPath).files || [];
        const accepted = (readJson(viewRequestsPath).requests || [])
            .filter(request => request.requester === me && request.status === "accepted")
            .map(request => {
                const wrapped = new Map((request.wrappedFileKeys || []).map(item => [item.fileId, item]));
                const ownerFiles = files
                    .filter(file => file.owner === request.recipient && wrapped.has(file.id))
                    .map(file => publicFileMeta(file, wrapped.get(file.id).wrappedDek));
                return {
                    id: request.id,
                    owner: request.recipient,
                    files: ownerFiles
                };
            });
        sendJson(res, 200, { requests: accepted });
        return;
    }

    if (req.method === "POST" && req.url === "/transfers") {
        const me = requireAuth(req, res);
        if (!me) return;
        readBody(req).then(body => {
            try {
                const payload = JSON.parse(body);
                const recipient = payload.recipient;
                const fileId = payload.fileId;
                const wrappedDek = payload.wrappedDek;
                if (!recipient || !USERNAME_RE.test(recipient) || me === recipient) {
                    sendJson(res, 400, { error: "Invalid recipient" });
                    return;
                }
                if (typeof fileId !== "string" || typeof wrappedDek !== "string" || wrappedDek.length < 100) {
                    sendJson(res, 400, { error: "Invalid file transfer data" });
                    return;
                }
                const userDB = readJson(userDbPath);
                const recipientUser = (userDB.users || []).find(user => user.usernameText === recipient);
                if (!recipientUser) {
                    sendJson(res, 404, { error: "Recipient not found" });
                    return;
                }
                if (!recipientUser.publicKeyJwk) {
                    sendJson(res, 409, { error: "Recipient cannot receive encrypted files yet" });
                    return;
                }
                const file = findFile(fileId);
                if (!file || file.owner !== me) {
                    sendJson(res, 404, { error: "File not found" });
                    return;
                }
                if (!file.signed || !file.signature) {
                    sendJson(res, 409, { error: "Only signed PDF files can be sent" });
                    return;
                }
                if (file.mime !== "application/pdf") {
                    sendJson(res, 400, { error: "Only PDF files can be sent" });
                    return;
                }

                const sourcePath = path.join(filesFolder, `${file.id}.bin`);
                if (!fs.existsSync(sourcePath)) {
                    sendJson(res, 404, { error: "Encrypted file content not found" });
                    return;
                }
                const transferDb = readJson(transfersPath);
                if (!Array.isArray(transferDb.transfers)) transferDb.transfers = [];
                const transferId = randomUUID();
                const snapshotPath = path.join(transfersFolder, `${transferId}.bin`);
                fs.copyFileSync(sourcePath, snapshotPath);
                securePrivateFile(snapshotPath);
                const transfer = {
                    id: transferId,
                    sender: me,
                    recipient,
                    fileId: file.id,
                    filename: file.filename,
                    field: file.field,
                    mime: file.mime,
                    size: file.size,
                    alg: "AES-GCM",
                    iv: file.iv,
                    wrappedDek,
                    version: file.version,
                    signature: file.signature,
                    sentAt: new Date().toISOString()
                };
                transferDb.transfers.push(transfer);
                writeJson(transfersPath, transferDb);
                sendJson(res, 201, { success: true, transfer: { id: transfer.id } });
            } catch {
                sendJson(res, 400, { error: "Invalid request body" });
            }
        }).catch(() => sendJson(res, 413, { error: "Body too large" }));
        return;
    }

    if (req.method === "GET" && req.url === "/transfers") {
        const me = requireAuth(req, res);
        if (!me) return;
        const userDB = readJson(userDbPath);
        const users = new Map((userDB.users || []).map(user => [user.usernameText, user]));
        const transfers = readJson(transfersPath).transfers || [];
        const safe = transfer => {
            const sender = users.get(transfer.sender);
            return {
                id: transfer.id,
                sender: transfer.sender,
                recipient: transfer.recipient,
                fileId: transfer.fileId,
                filename: transfer.filename,
                field: transfer.field,
                mime: transfer.mime,
                size: transfer.size,
                signature: transfer.signature || null,
                sentAt: transfer.sentAt,
                senderSigningCertDer: sender?.signingCertDer || null,
                senderSigningPublicKeyJwk: sender?.signingPublicKeyJwk || null
            };
        };
        sendJson(res, 200, {
            incoming: transfers.filter(transfer => transfer.recipient === me).map(safe),
            outgoing: transfers.filter(transfer => transfer.sender === me).map(safe)
        });
        return;
    }

    if (req.method === "GET" && /^\/transfers\/[^/]+\/(meta|content)$/.test(req.url)) {
        const me = requireAuth(req, res);
        if (!me) return;
        const url = new URL(req.url, "http://localhost");
        const match = /^\/transfers\/([^/]+)\/(meta|content)$/.exec(url.pathname);
        if (!match) {
            sendJson(res, 400, { error: "Bad transfer request" });
            return;
        }
        const transferId = decodeURIComponent(match[1]);
        const action = match[2];
        const transfer = (readJson(transfersPath).transfers || [])
            .find(item => item.id === transferId && item.recipient === me);
        if (!transfer) {
            sendJson(res, 404, { error: "Transfer not found" });
            return;
        }
        if (action === "meta") {
            const sender = findUser(transfer.sender);
            sendJson(res, 200, {
                id: transfer.id,
                sender: transfer.sender,
                recipient: transfer.recipient,
                filename: transfer.filename,
                field: transfer.field,
                mime: transfer.mime,
                size: transfer.size,
                iv: transfer.iv,
                wrappedDek: transfer.wrappedDek,
                alg: transfer.alg,
                version: transfer.version,
                signature: transfer.signature,
                sentAt: transfer.sentAt,
                senderSigningCertDer: sender?.signingCertDer || null,
                senderSigningPublicKeyJwk: sender?.signingPublicKeyJwk || null
            });
            return;
        }
        const encryptedPath = path.join(transfersFolder, `${transfer.id}.bin`);
        if (!fs.existsSync(encryptedPath)) {
            sendJson(res, 404, { error: "Ciphertext not found" });
            return;
        }
        const stat = fs.statSync(encryptedPath);
        res.writeHead(200, {
            "Content-Type": "application/octet-stream",
            "Content-Length": stat.size,
            "Cache-Control": "no-store"
        });
        fs.createReadStream(encryptedPath).pipe(res);
        return;
    }

    if (req.method === "GET" && req.url === "/sections") {
        const me = requireAuth(req, res);
        if (!me) return;
        const sections = readJson(sectionsPath).sections || {};
        sendJson(res, 200, { sections: sections[me] || {} });
        return;
    }

    if (req.method === "POST" && req.url.startsWith("/sections/")) {
        const me = requireAuth(req, res);
        if (!me) return;
        const section = decodeURIComponent(req.url.split("?")[0].slice("/sections/".length));
        if (!SECTIONS.includes(section)) {
            sendJson(res, 400, { error: "Unknown section" });
            return;
        }
        readBody(req).then(body => {
            try {
                const record = JSON.parse(body);
                if (record?.alg !== "AES-GCM" ||
                    typeof record.iv !== "string" ||
                    typeof record.ciphertext !== "string" ||
                    typeof record.wrappedDek !== "string") {
                    sendJson(res, 400, { error: "Invalid encrypted section" });
                    return;
                }
                const db = readJson(sectionsPath);
                if (!db.sections) db.sections = {};
                if (!db.sections[me]) db.sections[me] = {};
                db.sections[me][section] = {
                    alg: "AES-GCM",
                    iv: record.iv,
                    ciphertext: record.ciphertext,
                    wrappedDek: record.wrappedDek,
                    version: Number(record.version) || 1,
                    updatedAt: new Date().toISOString()
                };
                writeJson(sectionsPath, db);
                sendJson(res, 200, { success: true });
            } catch {
                sendJson(res, 400, { error: "Invalid request body" });
            }
        }).catch(() => sendJson(res, 413, { error: "Body too large" }));
        return;
    }

    if (req.method === "GET" && req.url === "/files") {
        const me = requireAuth(req, res);
        if (!me) return;
        const files = (readJson(filesPath).files || [])
            .filter(file => file.owner === me)
            .map(file => publicFileMeta(file, file.wrappedDek));
        sendJson(res, 200, { files });
        return;
    }

    if (req.method === "POST" && req.url === "/files") {
        const me = requireAuth(req, res);
        if (!me) {
            req.resume();
            return;
        }

        const busboy = Busboy({ headers: req.headers, limits: { fileSize: 50 * 1024 * 1024 } });
        const meta = {};
        let receivedFile = false;
        let tempPath = null;
        let failed = null;
        const pending = [];

        const fail = (code, message) => {
            if (!failed) failed = { code, message };
        };

        busboy.on("field", (name, value) => {
            if (["field", "filename", "iv", "wrappedDek", "alg", "version"].includes(name)) {
                meta[name] = value;
            }
        });

        busboy.on("file", (name, file) => {
            if (receivedFile) {
                fail(400, "Only one file is allowed");
                file.resume();
                return;
            }
            receivedFile = true;
            const id = randomUUID();
            tempPath = path.join(filesFolder, `${id}.bin`);
            meta.id = id;
            const writeStream = fs.createWriteStream(tempPath);
            pending.push(new Promise((resolve, reject) => {
                writeStream.on("finish", resolve);
                writeStream.on("error", reject);
            }));
            file.on("limit", () => fail(413, "File too large"));
            file.pipe(writeStream);
        });

        busboy.on("error", error => fail(400, error.message));

        busboy.on("close", async () => {
            try {
                await Promise.all(pending);
                if (failed) throw Object.assign(new Error(failed.message), { code: failed.code });
                if (!receivedFile || !meta.id || !meta.filename || !meta.field || !meta.iv || !meta.wrappedDek) {
                    throw Object.assign(new Error("Missing file data"), { code: 400 });
                }

                securePrivateFile(tempPath);
                const filename = path.basename(meta.filename);
                const field = meta.field;
                if (filename !== meta.filename || !USERNAME_RE.test(me)) {
                    throw Object.assign(new Error("Invalid filename"), { code: 400 });
                }
                const ext = path.extname(filename).toLowerCase();
                const allowed =
                    (field === "nationalId" && [".jpg", ".jpeg", ".png"].includes(ext)) ||
                    ((field === "transcript" || field === "motivation") && [".pdf", ".docx", ".xls", ".xlsx"].includes(ext)) ||
                    (field === "video" && ext === ".mp4") ||
                    (field === "general" && [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".mp4", ".txt", ".jpg", ".jpeg", ".png"].includes(ext));
                if (!allowed) {
                    throw Object.assign(new Error("Invalid file type"), { code: 400 });
                }

                const fileRecord = {
                    id: meta.id,
                    owner: me,
                    filename,
                    field,
                    mime: mimeForFilename(filename),
                    size: fs.statSync(tempPath).size,
                    alg: "AES-GCM",
                    iv: meta.iv,
                    wrappedDek: meta.wrappedDek,
                    version: Number(meta.version) || 1,
                    createdAt: new Date().toISOString()
                };

                const db = readJson(filesPath);
                if (!Array.isArray(db.files)) db.files = [];
                db.files.push(fileRecord);
                writeJson(filesPath, db);
                sendJson(res, 201, {
                    success: true,
                    filename,
                    file: publicFileMeta(fileRecord, fileRecord.wrappedDek)
                });
            } catch (error) {
                if (tempPath) fs.rmSync(tempPath, { force: true });
                if (!res.headersSent) sendJson(res, error.code || 500, { error: error.message || "Could not store file" });
            }
        });

        req.pipe(busboy);
        return;
    }

    if (req.method === "POST" && /^\/files\/[^/]+\/sign$/.test(req.url)) {
        const me = requireAuth(req, res);
        if (!me) {
            req.resume();
            return;
        }
        const fileId = decodeURIComponent(req.url.split("?")[0].slice("/files/".length, -"/sign".length));
        const file = findFile(fileId);
        if (!file) {
            req.resume();
            sendJson(res, 404, { error: "File not found" });
            return;
        }
        if (file.owner !== me) {
            req.resume();
            sendJson(res, 403, { error: "Forbidden" });
            return;
        }
        if (!String(file.filename).toLowerCase().endsWith(".pdf")) {
            req.resume();
            sendJson(res, 400, { error: "Only PDF files can be signed" });
            return;
        }
        if (file.signed) {
            req.resume();
            sendJson(res, 409, { error: "File is already signed" });
            return;
        }

        const busboy = Busboy({ headers: req.headers, limits: { fileSize: 50 * 1024 * 1024 } });
        const meta = {};
        let tempPath = null;
        let receivedFile = false;
        let failed = null;
        const pending = [];
        const fail = (code, message) => {
            if (!failed) failed = { code, message };
        };

        busboy.on("field", (name, value) => {
            if (["filename", "iv", "wrappedDek", "alg", "version", "signature"].includes(name)) {
                meta[name] = value;
            }
        });
        busboy.on("file", (name, stream) => {
            if (receivedFile) {
                fail(400, "Only one file is allowed");
                stream.resume();
                return;
            }
            receivedFile = true;
            tempPath = path.join(filesFolder, `${fileId}.signing.tmp`);
            const writeStream = fs.createWriteStream(tempPath);
            pending.push(new Promise((resolve, reject) => {
                writeStream.on("finish", resolve);
                writeStream.on("error", reject);
            }));
            stream.on("limit", () => fail(413, "File too large"));
            stream.pipe(writeStream);
        });
        busboy.on("error", error => fail(400, error.message));
        busboy.on("close", async () => {
            try {
                await Promise.all(pending);
                if (failed) throw Object.assign(new Error(failed.message), { code: failed.code });
                if (!receivedFile || !meta.iv || !meta.wrappedDek || !meta.signature) {
                    throw Object.assign(new Error("Missing signed file data"), { code: 400 });
                }
                if (meta.filename !== file.filename) {
                    throw Object.assign(new Error("Signed file must keep its original filename"), { code: 400 });
                }
                let signature;
                try {
                    signature = JSON.parse(meta.signature);
                } catch {
                    throw Object.assign(new Error("Invalid signature metadata"), { code: 400 });
                }
                if (signature?.alg !== "CMS-SHA256-RSA" ||
                    typeof signature.signer !== "string" ||
                    typeof signature.certB64 !== "string" ||
                    typeof signature.documentHash !== "string" ||
                    typeof signature.signedAt !== "string") {
                    throw Object.assign(new Error("Invalid signature metadata"), { code: 400 });
                }
                const signerUser = findUser(me);
                if (!signerUser?.signingCertDer ||
                    signature.signer !== me ||
                    signature.certB64 !== signerUser.signingCertDer) {
                    throw Object.assign(new Error("Signature does not match the account signing key"), { code: 400 });
                }

                securePrivateFile(tempPath);
                const targetPath = path.join(filesFolder, `${fileId}.bin`);
                fs.renameSync(tempPath, targetPath);
                securePrivateFile(targetPath);
                tempPath = null;

                const db = readJson(filesPath);
                const record = (db.files || []).find(item => item.id === fileId);
                if (!record) throw Object.assign(new Error("File not found"), { code: 404 });
                record.iv = meta.iv;
                record.wrappedDek = meta.wrappedDek;
                record.alg = "AES-GCM";
                record.version = Number(meta.version) || 1;
                record.size = fs.statSync(targetPath).size;
                record.signed = true;
                record.signature = {
                    alg: signature.alg,
                    signer: signature.signer,
                    signedAt: signature.signedAt,
                    certB64: signature.certB64,
                    documentHash: signature.documentHash
                };
                record.signedAt = new Date().toISOString();
                writeJson(filesPath, db);

                const requestDb = readJson(viewRequestsPath);
                for (const request of requestDb.requests || []) {
                    if (request.recipient !== me) continue;
                    request.wrappedFileKeys = (request.wrappedFileKeys || []).filter(item => item.fileId !== fileId);
                }
                writeJson(viewRequestsPath, requestDb);

                sendJson(res, 200, { success: true, file: publicFileMeta(record, record.wrappedDek) });
            } catch (error) {
                if (tempPath) fs.rmSync(tempPath, { force: true });
                if (!res.headersSent) sendJson(res, error.code || 500, { error: error.message || "Could not store signed file" });
            }
        });
        req.pipe(busboy);
        return;
    }

    if (req.method === "DELETE" && req.url.startsWith("/files/")) {
        const me = requireAuth(req, res);
        if (!me) return;
        const fileId = decodeURIComponent(req.url.split("?")[0].slice("/files/".length));
        const file = findFile(fileId);
        if (!file) {
            sendJson(res, 404, { error: "File not found" });
            return;
        }
        if (file.owner !== me) {
            sendJson(res, 403, { error: "Forbidden" });
            return;
        }

        const filesDb = readJson(filesPath);
        filesDb.files = (filesDb.files || []).filter(item => item.id !== fileId);
        writeJson(filesPath, filesDb);
        fs.rmSync(path.join(filesFolder, `${fileId}.bin`), { force: true });

        const requestDb = readJson(viewRequestsPath);
        for (const request of requestDb.requests || []) {
            if (request.recipient !== me) continue;
            request.wrappedFileKeys = (request.wrappedFileKeys || []).filter(item => item.fileId !== fileId);
        }
        writeJson(viewRequestsPath, requestDb);

        const transferDb = readJson(transfersPath);
        for (const item of transferDb.transfers || []) {
            if (item.fileId === fileId) {
                fs.rmSync(path.join(transfersFolder, `${item.id}.bin`), { force: true });
            }
        }
        transferDb.transfers = (transferDb.transfers || []).filter(item => item.fileId !== fileId);
        writeJson(transfersPath, transferDb);
        sendJson(res, 200, { success: true });
        return;
    }

    if (req.method === "GET" && req.url.startsWith("/files/")) {
        const me = requireAuth(req, res);
        if (!me) return;
        const parts = req.url.split("?")[0].slice("/files/".length).split("/").map(decodeURIComponent);
        const [fileId, action] = parts;
        if (!fileId || !["meta", "content"].includes(action)) {
            sendJson(res, 400, { error: "Bad file request" });
            return;
        }

        const file = findFile(fileId);
        if (!file) {
            sendJson(res, 404, { error: "File not found" });
            return;
        }

        let wrappedDek = null;
        if (me === file.owner) {
            wrappedDek = file.wrappedDek;
        } else {
            const request = acceptedRequestFor(me, file.owner);
            const key = wrappedFileKeyFor(request, file.id);
            if (!key) {
                res.writeHead(403);
                res.end("Forbidden");
                return;
            }
            wrappedDek = key.wrappedDek;
        }

        if (action === "meta") {
            sendJson(res, 200, publicFileMeta(file, wrappedDek));
            return;
        }

        const encryptedPath = path.join(filesFolder, `${file.id}.bin`);
        if (!fs.existsSync(encryptedPath)) {
            sendJson(res, 404, { error: "Ciphertext not found" });
            return;
        }
        const stat = fs.statSync(encryptedPath);
        res.writeHead(200, {
            "Content-Type": "application/octet-stream",
            "Content-Length": stat.size,
            "Cache-Control": "no-store"
        });
        fs.createReadStream(encryptedPath).pipe(res);
        return;
    }

    sendJson(res, 404, { error: "Not found" });
});

server.listen(3000, () => {
    console.log("Go to http://localhost:3000\n");
});
