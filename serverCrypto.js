import {
    constants,
    createCipheriv,
    createDecipheriv,
    createPrivateKey,
    createPublicKey,
    privateDecrypt,
    publicEncrypt,
    randomBytes
} from "node:crypto";

export function b64(value) {
    return Buffer.from(value).toString("base64");
}

export function unb64(value) {
    return Buffer.from(String(value), "base64");
}

export function vaultAad(username) {
    return `vault|${username}|v1`;
}

export function sectionAad(username, section) {
    return `section|${username}|${section}|v1`;
}

export function fileAad(filename, field) {
    return `file|${filename}|${field}|v1`;
}

function wrapDek(dek, publicKeyJwk) {
    const key = createPublicKey({ key: publicKeyJwk, format: "jwk" });
    return publicEncrypt(
        {
            key,
            padding: constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: "sha256"
        },
        dek
    );
}

export function encryptRecord(plaintext, publicKeyJwk, aadText) {
    const dek = randomBytes(32);
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", dek, iv);
    if (aadText) cipher.setAAD(Buffer.from(aadText));
    const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const ciphertext = Buffer.concat([body, cipher.getAuthTag()]);

    return {
        alg: "AES-GCM",
        iv: b64(iv),
        ciphertext: b64(ciphertext),
        wrappedDek: b64(wrapDek(dek, publicKeyJwk)),
        version: 1
    };
}

export function encryptRecordBytes(plaintext, publicKeyJwk, aadText) {
    const dek = randomBytes(32);
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", dek, iv);
    if (aadText) cipher.setAAD(Buffer.from(aadText));
    const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const ciphertext = Buffer.concat([body, cipher.getAuthTag()]);

    return {
        alg: "AES-GCM",
        iv: b64(iv),
        ciphertext,
        wrappedDek: b64(wrapDek(dek, publicKeyJwk)),
        version: 1
    };
}

export function decryptRecord(record, privateKeyPem, aadText) {
    const key = createPrivateKey(privateKeyPem);
    const dek = privateDecrypt(
        {
            key,
            padding: constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: "sha256"
        },
        unb64(record.wrappedDek)
    );
    const data = unb64(record.ciphertext);
    const tag = data.subarray(data.length - 16);
    const body = data.subarray(0, data.length - 16);
    const decipher = createDecipheriv("aes-256-gcm", dek, unb64(record.iv));
    if (aadText) decipher.setAAD(Buffer.from(aadText));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(body), decipher.final()]);
}

export function mimeForFilename(filename) {
    const ext = String(filename || "").toLowerCase().split(".").pop();
    if (ext === "jpg" || ext === "jpeg") return "image/jpeg";
    if (ext === "png") return "image/png";
    if (ext === "pdf") return "application/pdf";
    if (ext === "mp4") return "video/mp4";
    if (ext === "txt") return "text/plain";
    return "application/octet-stream";
}
