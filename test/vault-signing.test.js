import { readFileSync } from "node:fs";
import { beforeAll, describe, expect, it } from "vitest";
import * as PDFLib from "pdf-lib";

let Crypto;
let PDF;

beforeAll(() => {
    globalThis.PDFLib = PDFLib;
    const pdfSignModule = { exports: {} };
    new Function("module", readFileSync(new URL("../pages/pdf-sign.js", import.meta.url), "utf8"))(pdfSignModule);
    PDF = pdfSignModule.exports;
    globalThis.KIPdfSign = PDF;

    const cryptoModule = { exports: {} };
    new Function("module", readFileSync(new URL("../pages/crypto-client.js", import.meta.url), "utf8"))(cryptoModule);
    Crypto = cryptoModule.exports;
});

describe("vault-backed signing keys", () => {
    it("generates, wraps, unlocks, and uses a stable signing key", async () => {
        const vault = await Crypto.createVault("correct horse battery staple", "alice", 1000);
        expect(vault.signingPublicKeyJwk?.kty).toBe("RSA");
        expect(vault.signingCertDer.length).toBeGreaterThan(100);
        expect(vault.privateKey.extractable).toBe(false);
        expect(vault.signingPrivateKey.extractable).toBe(false);

        const login = await Crypto.beginLogin("correct horse battery staple", vault.kdf.auth);
        const signingKey = await login.unlockSigning("alice", {
            kdf: { kek: vault.kdf.kek },
            encryptedSigningPrivateKey: vault.encryptedSigningPrivateKey
        });
        expect(signingKey).toBeTruthy();

        const document = await PDFLib.PDFDocument.create();
        document.addPage([400, 300]).drawText("Vault signing integration", { x: 30, y: 250, size: 14 });
        const signed = await PDF.signPdf(await document.save(), {
            privateKey: signingKey,
            certDer: PDF.unb64(vault.signingCertDer),
            signer: "alice"
        });
        const result = await PDF.verifyPdf(signed.bytes, {
            certDer: PDF.unb64(vault.signingCertDer)
        });
        expect(result.valid).toBe(true);
        expect(result.signer).toContain("alice");
    });

    it("rejects the wrong password when unwrapping the signing key", async () => {
        const vault = await Crypto.createVault("right password", "bob", 1000);
        const login = await Crypto.beginLogin("wrong password", vault.kdf.auth);
        await expect(login.unlockSigning("bob", {
            kdf: { kek: vault.kdf.kek },
            encryptedSigningPrivateKey: vault.encryptedSigningPrivateKey
        })).rejects.toThrow();
    });
});
