import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
    encryptRecord,
    encryptRecordBytes,
    fileAad,
    mimeForFilename,
    sectionAad
} from "./serverCrypto.js";

const SECTIONS = ["personal", "academic", "parent", "documents"];
const METHODS = ["AES", "DES", "RC4"];

function uniqueExistingFiles(dir, prefix) {
    if (!fs.existsSync(dir)) return [];
    return fs.readdirSync(dir).filter(name => name.startsWith(`${prefix}_`));
}

function removeIfExists(file) {
    try {
        fs.rmSync(file, { force: true });
    } catch { }
}

function runPythonBuffer(args) {
    return new Promise((resolve, reject) => {
        const py = spawn("python", args);
        const chunks = [];
        let err = "";
        py.stdout.on("data", chunk => chunks.push(chunk));
        py.stderr.on("data", chunk => err += chunk);
        py.on("error", reject);
        py.on("close", code => {
            if (code === 0) resolve(Buffer.concat(chunks));
            else reject(new Error(err || `exit ${code}`));
        });
        py.stdin.end();
    });
}

export async function migrateLegacyUser({ username, publicKeyJwk, paths, readJson, writeJson, runPython }) {
    const sectionsDb = readJson(paths.sectionsPath);
    if (!sectionsDb.sections) sectionsDb.sections = {};

    const filesDb = readJson(paths.filesPath);
    if (!Array.isArray(filesDb.files)) filesDb.files = [];

    for (const file of filesDb.files.filter(item => item.owner === username)) {
        removeIfExists(path.join(paths.filesDir, `${file.id}.bin`));
    }
    filesDb.files = filesDb.files.filter(item => item.owner !== username);
    delete sectionsDb.sections[username];

    let legacySections = {};
    try {
        const raw = await runPython(["py_files/crypto_user.py", "decrypt_user", username, "AES"]);
        legacySections = JSON.parse(raw).sections || {};
    } catch (error) {
        console.warn(`[MIGRATE] no legacy sections for ${username}: ${error.message}`);
    }

    for (const section of SECTIONS) {
        const data = legacySections[section];
        if (!data) continue;
        const record = encryptRecord(
            Buffer.from(JSON.stringify(data), "utf8"),
            publicKeyJwk,
            sectionAad(username, section)
        );
        sectionsDb.sections[username] ||= {};
        sectionsDb.sections[username][section] = {
            ...record,
            updatedAt: new Date().toISOString()
        };
    }

    const documentFiles = Array.isArray(legacySections.documents?.files)
        ? legacySections.documents.files
        : [];
    let migratedFiles = 0;

    fs.mkdirSync(paths.filesDir, { recursive: true });
    for (const entry of documentFiles) {
        const filename = entry?.filename;
        const field = entry?.field || "general";
        if (!filename || path.basename(filename) !== filename) continue;
        try {
            const plaintext = await runPythonBuffer([
                "py_files/file_encrypt.py",
                "decrypt_file",
                username,
                filename
            ]);
            const record = encryptRecordBytes(
                plaintext,
                publicKeyJwk,
                fileAad(filename, field)
            );
            const id = randomUUID();
            const encryptedPath = path.join(paths.filesDir, `${id}.bin`);
            fs.writeFileSync(encryptedPath, record.ciphertext);
            try { fs.chmodSync(encryptedPath, 0o600); } catch { }
            filesDb.files.push({
                id,
                owner: username,
                filename,
                field,
                mime: mimeForFilename(filename),
                size: plaintext.length,
                alg: record.alg,
                iv: record.iv,
                wrappedDek: record.wrappedDek,
                version: record.version,
                createdAt: new Date().toISOString()
            });
            migratedFiles += 1;
        } catch (error) {
            console.warn(`[MIGRATE] could not migrate ${username}/${filename}: ${error.message}`);
        }
    }

    for (const section of SECTIONS) {
        for (const method of METHODS) {
            removeIfExists(path.join(paths.dataDir, `${username}.${section}.${method.toLowerCase()}.enc`));
        }
    }
    for (const method of METHODS) {
        for (const name of uniqueExistingFiles(path.join(paths.encryptedDir, method), username)) {
            removeIfExists(path.join(paths.encryptedDir, method, name));
        }
    }
    for (const entry of documentFiles) {
        if (entry?.filename && path.basename(entry.filename) === entry.filename) {
            removeIfExists(path.join(paths.userUploadsDir, entry.filename));
        }
    }

    removeIfExists(path.join(paths.keysDir, `${username}_private.pem`));
    removeIfExists(path.join(paths.keysDir, `${username}_public.pem`));

    const viewDb = readJson(paths.viewRequestsPath);
    viewDb.requests = (viewDb.requests || []).filter(request => {
        const involvesUser = request.requester === username || request.recipient === username;
        if (involvesUser && request.status === "accepted") return false;
        if (involvesUser) {
            delete request.keyForRecipient;
            delete request.keyForStorage;
        }
        return true;
    });

    writeJson(paths.sectionsPath, sectionsDb);
    writeJson(paths.filesPath, filesDb);
    writeJson(paths.viewRequestsPath, viewDb);

    return {
        sections: Object.keys(sectionsDb.sections[username] || {}).length,
        files: migratedFiles
    };
}
