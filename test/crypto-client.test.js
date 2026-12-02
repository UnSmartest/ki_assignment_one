import { readFileSync } from "node:fs";
import { beforeAll, describe, expect, it } from "vitest";

// crypto-client.js is a browser (UMD) script, not an ES module, and package.json has
// "type": "module", so we evaluate its source with a fake CommonJS `module` object.
// Node 20+ provides Web Crypto, so the file runs unchanged.
let KI;
const subtle = globalThis.crypto.subtle;
const FAST = 1000; // PBKDF2 iterations: tests don't need production cost

beforeAll(() => {
    const source = readFileSync(new URL("../pages/crypto-client.js", import.meta.url), "utf8");
    const module = { exports: {} };
    new Function("module", source)(module);
    KI = module.exports;
});

// What /vault returns to the browser after sign-in
const vaultRecordOf = (vault) => ({
    publicKeyJwk: vault.publicKeyJwk,
    encryptedPrivateKey: vault.encryptedPrivateKey,
    kdf: { kek: vault.kdf.kek }
});

// Proves a private key is the right one: unwrap a DEK that was wrapped for the public key
async function roundTrips(vault, privateKey) {
    const record = await KI.encryptJson({ hello: "world" }, vault.publicKeyJwk, "aad");
    return KI.decryptJson(record, privateKey, "aad");
}

describe("createVault (kdf v2: PBKDF2 once, HKDF twice)", () => {
    it("uses one salt for both entries but different HKDF labels", async () => {
        const vault = await KI.createVault("pw-correct", "alice", FAST);
        expect(vault.kdf.auth.salt).toBe(vault.kdf.kek.salt);
        expect(vault.kdf.auth.info).not.toBe(vault.kdf.kek.info);
    });

    it("returns a non-extractable private key that already works", async () => {
        const vault = await KI.createVault("pw-correct", "alice", FAST);
        expect(vault.privateKey.extractable).toBe(false);
        expect(await roundTrips(vault, vault.privateKey)).toEqual({ hello: "world" });
    });

    it("the auth key reveals nothing usable as the KEK", async () => {
        const vault = await KI.createVault("pw-correct", "alice", FAST);
        // Pretend the server (which knows authKey) tries to use it as the vault key.
        const guess = await subtle.importKey("raw", KI.unb64(vault.authKey), "AES-GCM", false, ["decrypt"]);
        await expect(subtle.decrypt(
            {
                name: "AES-GCM",
                iv: KI.unb64(vault.encryptedPrivateKey.iv),
                additionalData: new TextEncoder().encode("vault|alice|v1")
            },
            guess,
            KI.unb64(vault.encryptedPrivateKey.ciphertext)
        )).rejects.toThrow();
    });
});

describe("beginLogin + unlockVault (v2 account)", () => {
    it("re-derives the same auth key and unlocks the same private key", async () => {
        const vault = await KI.createVault("pw-correct", "alice", FAST);
        const login = await KI.beginLogin("pw-correct", vault.kdf.auth);
        expect(login.authKey).toBe(vault.authKey);

        const key = await login.unlock("alice", vaultRecordOf(vault));
        expect(await roundTrips(vault, key)).toEqual({ hello: "world" });
    });

    it("a wrong password gives a different auth key and cannot unlock", async () => {
        const vault = await KI.createVault("pw-correct", "alice", FAST);
        const login = await KI.beginLogin("pw-WRONG", vault.kdf.auth);
        expect(login.authKey).not.toBe(vault.authKey);
        await expect(login.unlock("alice", vaultRecordOf(vault))).rejects.toThrow();
    });

    it("the vault is bound to the username (AAD)", async () => {
        const vault = await KI.createVault("pw-correct", "alice", FAST);
        const login = await KI.beginLogin("pw-correct", vault.kdf.auth);
        await expect(login.unlock("mallory", vaultRecordOf(vault))).rejects.toThrow();
    });

    it("rejects KDF labels that the client did not expect", async () => {
        const vault = await KI.createVault("pw-correct", "alice", FAST);
        await expect(KI.beginLogin("pw-correct", { ...vault.kdf.auth, info: "something-else" }))
            .rejects.toThrow(/label/i);

        const login = await KI.beginLogin("pw-correct", vault.kdf.auth);
        const tampered = vaultRecordOf(vault);
        tampered.kdf.kek = { ...tampered.kdf.kek, info: vault.kdf.auth.info }; // "use the auth key as KEK"
        await expect(login.unlock("alice", tampered)).rejects.toThrow(/label/i);
    });
});

describe("legacy v1 accounts (two salts, no HKDF) still work", () => {
    async function makeLegacyVault(password, username) {
        const kekSalt = KI.b64(KI.randomBytes(16));
        const authSalt = KI.b64(KI.randomBytes(16));
        const kek = await KI.deriveKek(password, kekSalt, FAST);
        const keyPair = await subtle.generateKey(
            { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
            true, ["encrypt", "decrypt"]
        );
        const iv = KI.randomBytes(12);
        const ciphertext = await subtle.encrypt(
            { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(`vault|${username}|v1`) },
            kek,
            await subtle.exportKey("pkcs8", keyPair.privateKey)
        );
        return {
            authKey: await KI.deriveAuthKey(password, authSalt, FAST),
            publicKeyJwk: await subtle.exportKey("jwk", keyPair.publicKey),
            encryptedPrivateKey: { alg: "AES-GCM", iv: KI.b64(iv), ciphertext: KI.b64(ciphertext), version: 1 },
            kdf: {
                kek: { name: "PBKDF2-SHA256", iterations: FAST, salt: kekSalt },
                auth: { name: "PBKDF2-SHA256", iterations: FAST, salt: authSalt }
            }
        };
    }

    it("beginLogin falls back to separate derivations and unlocks", async () => {
        const legacy = await makeLegacyVault("old-password", "bob");
        const login = await KI.beginLogin("old-password", legacy.kdf.auth);
        expect(login.authKey).toBe(legacy.authKey);

        const key = await login.unlock("bob", vaultRecordOf(legacy));
        expect(key.extractable).toBe(false);
        expect(await roundTrips(legacy, key)).toEqual({ hello: "world" });
    });
});
