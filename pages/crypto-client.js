(function (root, factory) {
    const api = factory(root);
    if (typeof module === "object" && module.exports) {
        module.exports = api;
    } else {
        root.KICrypto = api;
    }
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
    const subtle = root.crypto.subtle;
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    const PBKDF2_ITERATIONS = 600000;

    // KDF scheme "v2": ONE PBKDF2 run -> master secret -> HKDF splits it into two
    // independent keys (auth key for the server, KEK for the vault).
    // The labels double as a version marker and as domain separation.
    const KDF_SCHEME = "PBKDF2-HKDF-SHA256";
    const INFO_AUTH = "ki-auth-v1";
    const INFO_KEK = "ki-kek-v1";

    function toBytes(value) {
        if (value instanceof Uint8Array) return value;
        return new Uint8Array(value);
    }

    function b64(value) {
        const bytes = toBytes(value);
        if (root.Buffer) return root.Buffer.from(bytes).toString("base64");
        let binary = "";
        const chunk = 0x8000;
        for (let i = 0; i < bytes.length; i += chunk) {
            binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
        }
        return root.btoa(binary);
    }

    function unb64(value) {
        if (root.Buffer) return new Uint8Array(root.Buffer.from(String(value), "base64"));
        const binary = root.atob(String(value));
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        return bytes;
    }

    function randomBytes(length) {
        return root.crypto.getRandomValues(new Uint8Array(length));
    }

    function aad(text) {
        return text ? encoder.encode(text) : undefined;
    }

    async function deriveKek(password, saltB64, iterations = PBKDF2_ITERATIONS) {
        const baseKey = await subtle.importKey(
            "raw",
            encoder.encode(password),
            "PBKDF2",
            false,
            ["deriveKey"]
        );
        return subtle.deriveKey(
            {
                name: "PBKDF2",
                salt: unb64(saltB64),
                iterations,
                hash: "SHA-256"
            },
            baseKey,
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt", "decrypt"]
        );
    }

    async function deriveAuthKey(password, saltB64, iterations = PBKDF2_ITERATIONS) {
        const baseKey = await subtle.importKey(
            "raw",
            encoder.encode(password),
            "PBKDF2",
            false,
            ["deriveBits"]
        );
        const bits = await subtle.deriveBits(
            {
                name: "PBKDF2",
                salt: unb64(saltB64),
                iterations,
                hash: "SHA-256"
            },
            baseKey,
            256
        );
        return b64(bits);
    }

    // ---- v2 derivation: PBKDF2 once, HKDF twice ------------------------------
    async function deriveMaster(password, saltB64, iterations) {
        const baseKey = await subtle.importKey(
            "raw",
            encoder.encode(password),
            "PBKDF2",
            false,
            ["deriveBits"]
        );
        const bits = await subtle.deriveBits(
            { name: "PBKDF2", salt: unb64(saltB64), iterations, hash: "SHA-256" },
            baseKey,
            256
        );
        return subtle.importKey("raw", bits, "HKDF", false, ["deriveBits", "deriveKey"]);
    }

    function hkdfParams(info) {
        return { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: encoder.encode(info) };
    }

    async function hkdfAuthKey(master) {
        return b64(await subtle.deriveBits(hkdfParams(INFO_AUTH), master, 256));
    }

    function hkdfKek(master) {
        return subtle.deriveKey(
            hkdfParams(INFO_KEK),
            master,
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt", "decrypt"]
        );
    }

    // The server hands us the KDF parameters, so we never trust its label strings:
    // a v2 record must carry exactly the label this client expects for that purpose.
    function assertInfo(kdfPart, expected) {
        if (kdfPart.info !== expected) throw new Error("Unexpected KDF label");
    }

    function signingAad(username) {
        return `vault-sign|${username}|v1`;
    }

    // password -> KEK for either scheme. `master` is optional: if the caller already
    // ran PBKDF2 for the same salt/iterations, it is reused instead of recomputed.
    async function kekFromKdf(password, kekInfo, master) {
        if (!kekInfo.info) {
            return deriveKek(password, kekInfo.salt, kekInfo.iterations); // legacy v1
        }
        assertInfo(kekInfo, INFO_KEK);
        const m = master || await deriveMaster(password, kekInfo.salt, kekInfo.iterations);
        return hkdfKek(m);
    }

    async function importPublicKey(publicKeyJwk) {
        return subtle.importKey(
            "jwk",
            publicKeyJwk,
            { name: "RSA-OAEP", hash: "SHA-256" },
            true,
            ["encrypt"]
        );
    }

    async function wrapDek(dek, publicKeyJwk) {
        const publicKey = await importPublicKey(publicKeyJwk);
        const wrapped = await subtle.encrypt({ name: "RSA-OAEP" }, publicKey, dek);
        return b64(wrapped);
    }

    async function unwrapDek(wrappedDekB64, privateKey) {
        const raw = await subtle.decrypt(
            { name: "RSA-OAEP" },
            privateKey,
            unb64(wrappedDekB64)
        );
        return new Uint8Array(raw);
    }

    async function rewrapDek(wrappedDekB64, privateKey, newPublicKeyJwk) {
        const dek = await unwrapDek(wrappedDekB64, privateKey);
        return wrapDek(dek, newPublicKeyJwk);
    }

    async function createVault(password, username, iterations = PBKDF2_ITERATIONS) {
        const salt = b64(randomBytes(16));
        const master = await deriveMaster(password, salt, iterations);
        const [authKey, kek] = await Promise.all([hkdfAuthKey(master), hkdfKek(master)]);

        const keyPair = await subtle.generateKey(
            {
                name: "RSA-OAEP",
                modulusLength: 2048,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: "SHA-256"
            },
            true,
            ["encrypt", "decrypt"]
        );

        const publicKeyJwk = await subtle.exportKey("jwk", keyPair.publicKey);
        const privateKeyBytes = await subtle.exportKey("pkcs8", keyPair.privateKey);
        const iv = randomBytes(12);
        const encryptedPrivateKey = await subtle.encrypt(
            {
                name: "AES-GCM",
                iv,
                additionalData: aad(`vault|${username}|v1`)
            },
            kek,
            privateKeyBytes
        );

        // The key we just generated is extractable (we had to export it above). Re-import
        // the same bytes as NON-extractable so the caller can use it straight away, with
        // no second password prompt, and without the raw key ever being readable by JS.
        const privateKey = await importPrivateKey(privateKeyBytes);
        new Uint8Array(privateKeyBytes).fill(0);

        const result = {
            authKey,
            publicKeyJwk,
            encryptedPrivateKey: {
                alg: "AES-GCM",
                iv: b64(iv),
                ciphertext: b64(encryptedPrivateKey),
                version: 1
            },
            kdf: {
                // Same salt + iterations for both entries: the client runs PBKDF2 once.
                // They differ only in the HKDF label, which is what keeps the keys independent.
                kek: { name: KDF_SCHEME, iterations, salt, info: INFO_KEK },
                auth: { name: KDF_SCHEME, iterations, salt, info: INFO_AUTH }
            },
            privateKey // local use only; never send this to the server
        };

        if (root.KIPdfSign) {
            const signingMaterial = await root.KIPdfSign.generateSigningMaterial(username);
            const signingIv = randomBytes(12);
            const encryptedSigningPrivateKey = await subtle.encrypt(
                {
                    name: "AES-GCM",
                    iv: signingIv,
                    additionalData: aad(signingAad(username))
                },
                kek,
                signingMaterial.privateKeyPkcs8
            );
            new Uint8Array(signingMaterial.privateKeyPkcs8).fill(0);
            result.signingPublicKeyJwk = signingMaterial.publicKeyJwk;
            result.signingCertDer = b64(signingMaterial.certDer);
            result.encryptedSigningPrivateKey = {
                alg: "AES-GCM",
                iv: b64(signingIv),
                ciphertext: b64(encryptedSigningPrivateKey),
                version: 1
            };
            result.signingPrivateKey = signingMaterial.privateKey;
        }

        return result;
    }

    function importPrivateKey(pkcs8Bytes) {
        return subtle.importKey(
            "pkcs8",
            pkcs8Bytes,
            { name: "RSA-OAEP", hash: "SHA-256" },
            false,
            ["decrypt"]
        );
    }

    async function unlockVault(password, username, vaultRecord, master) {
        const kek = await kekFromKdf(password, vaultRecord.kdf.kek, master);
        const privateKeyBytes = await subtle.decrypt(
            {
                name: "AES-GCM",
                iv: unb64(vaultRecord.encryptedPrivateKey.iv),
                additionalData: aad(`vault|${username}|v1`)
            },
            kek,
            unb64(vaultRecord.encryptedPrivateKey.ciphertext)
        );
        const key = await importPrivateKey(privateKeyBytes);
        new Uint8Array(privateKeyBytes).fill(0);
        return key;
    }

    async function unlockVaultSigningKey(password, username, vaultRecord, master) {
        if (!vaultRecord.encryptedSigningPrivateKey || !root.KIPdfSign) return null;
        const kek = await kekFromKdf(password, vaultRecord.kdf.kek, master);
        const pkcs8Bytes = await subtle.decrypt(
            {
                name: "AES-GCM",
                iv: unb64(vaultRecord.encryptedSigningPrivateKey.iv),
                additionalData: aad(signingAad(username))
            },
            kek,
            unb64(vaultRecord.encryptedSigningPrivateKey.ciphertext)
        );
        const key = await root.KIPdfSign.importSigningPrivateKey(pkcs8Bytes);
        new Uint8Array(pkcs8Bytes).fill(0);
        return key;
    }

    // Sign-in helper: derives the auth key AND keeps what is needed to unlock the vault
    // afterwards, so the password only has to be typed once. For v2 accounts this costs a
    // single PBKDF2 run; for v1 (two-salt) accounts it falls back to the old two runs.
    async function beginLogin(password, authKdf) {
        if (!authKdf.info) {
            return {
                authKey: await deriveAuthKey(password, authKdf.salt, authKdf.iterations),
                unlock: (username, vaultRecord) => unlockVault(password, username, vaultRecord),
                unlockSigning: (username, vaultRecord) => unlockVaultSigningKey(password, username, vaultRecord)
            };
        }
        assertInfo(authKdf, INFO_AUTH);
        const master = await deriveMaster(password, authKdf.salt, authKdf.iterations);
        return {
            authKey: await hkdfAuthKey(master),
            unlock: (username, vaultRecord) => {
                const k = vaultRecord.kdf.kek;
                const sameParams = k.salt === authKdf.salt &&
                    Number(k.iterations) === Number(authKdf.iterations);
                return unlockVault(password, username, vaultRecord, sameParams ? master : undefined);
            },
            unlockSigning: (username, vaultRecord) => {
                const k = vaultRecord.kdf.kek;
                const sameParams = k.salt === authKdf.salt &&
                    Number(k.iterations) === Number(authKdf.iterations);
                return unlockVaultSigningKey(password, username, vaultRecord, sameParams ? master : undefined);
            }
        };
    }

    async function encryptJson(obj, publicKeyJwk, aadText = "") {
        const dek = randomBytes(32);
        const iv = randomBytes(12);
        const aesKey = await subtle.importKey("raw", dek, "AES-GCM", false, ["encrypt"]);
        const ciphertext = await subtle.encrypt(
            {
                name: "AES-GCM",
                iv,
                additionalData: aad(aadText)
            },
            aesKey,
            encoder.encode(JSON.stringify(obj))
        );

        return {
            alg: "AES-GCM",
            iv: b64(iv),
            ciphertext: b64(ciphertext),
            wrappedDek: await wrapDek(dek, publicKeyJwk),
            version: 1
        };
    }

    async function decryptJson(record, privateKey, aadText = "") {
        const dek = await unwrapDek(record.wrappedDek, privateKey);
        const aesKey = await subtle.importKey("raw", dek, "AES-GCM", false, ["decrypt"]);
        const plaintext = await subtle.decrypt(
            {
                name: "AES-GCM",
                iv: unb64(record.iv),
                additionalData: aad(aadText)
            },
            aesKey,
            unb64(record.ciphertext)
        );
        return JSON.parse(decoder.decode(plaintext));
    }

    async function encryptFile(file, publicKeyJwk, aadText = "") {
        const dek = randomBytes(32);
        const iv = randomBytes(12);
        const aesKey = await subtle.importKey("raw", dek, "AES-GCM", false, ["encrypt"]);
        const ciphertext = await subtle.encrypt(
            {
                name: "AES-GCM",
                iv,
                additionalData: aad(aadText)
            },
            aesKey,
            await file.arrayBuffer()
        );

        return {
            alg: "AES-GCM",
            iv: b64(iv),
            ciphertext,
            wrappedDek: await wrapDek(dek, publicKeyJwk),
            version: 1
        };
    }

    async function decryptFile(ciphertext, ivB64, wrappedDekB64, privateKey, aadText = "") {
        const dek = await unwrapDek(wrappedDekB64, privateKey);
        const aesKey = await subtle.importKey("raw", dek, "AES-GCM", false, ["decrypt"]);
        return subtle.decrypt(
            {
                name: "AES-GCM",
                iv: unb64(ivB64),
                additionalData: aad(aadText)
            },
            aesKey,
            ciphertext
        );
    }

    return {
        PBKDF2_ITERATIONS,
        b64,
        unb64,
        randomBytes,
        deriveKek,
        deriveAuthKey,
        beginLogin,
        createVault,
        unlockVault,
        unlockVaultSigningKey,
        encryptJson,
        decryptJson,
        encryptFile,
        decryptFile,
        rewrapDek,
        wrapDek,
        unwrapDek
    };
});
