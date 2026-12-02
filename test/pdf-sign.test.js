import { readFileSync } from "node:fs";
import { beforeAll, describe, expect, it } from "vitest";
import * as PDFLib from "pdf-lib";

let KI;
let PDF;

beforeAll(async () => {
    globalThis.PDFLib = PDFLib;
    const source = readFileSync(new URL("../pages/pdf-sign.js", import.meta.url), "utf8");
    const module = { exports: {} };
    new Function("module", source)(module);
    KI = module.exports;

    const document = await PDFLib.PDFDocument.create();
    const page = document.addPage([400, 300]);
    page.drawText("Digital signature integration test", { x: 30, y: 250, size: 14 });
    PDF = await document.save();
});

describe("embedded PDF CMS signatures", () => {
    it("signs a PDF and verifies the embedded signature", async () => {
        const material = await KI.generateSigningMaterial("alice");
        const signed = await KI.signPdf(PDF, {
            privateKey: material.privateKey,
            certDer: material.certDer,
            signer: "alice",
            signedAt: new Date("2026-12-02T00:00:00Z")
        });
        const result = await KI.verifyPdf(signed.bytes, { certDer: material.certDer });
        expect(result.valid).toBe(true);
        expect(result.signer).toContain("alice");
        expect(result.signedAt.toISOString()).toBe("2026-12-02T00:00:00.000Z");
        expect(signed.byteRange[0]).toBe(0);
        expect(signed.byteRange[2] + signed.byteRange[3]).toBe(signed.bytes.length);
    });

    it("rejects a document changed after signing", async () => {
        const material = await KI.generateSigningMaterial("bob");
        const signed = await KI.signPdf(PDF, {
            privateKey: material.privateKey,
            certDer: material.certDer,
            signer: "bob"
        });
        const tampered = new Uint8Array(signed.bytes);
        tampered[30] ^= 1;
        const result = await KI.verifyPdf(tampered, { certDer: material.certDer });
        expect(result.valid).toBe(false);
        expect(result.reason).toMatch(/hash/i);
    });

    it("rejects a signature presented as another sender", async () => {
        const alice = await KI.generateSigningMaterial("alice");
        const mallory = await KI.generateSigningMaterial("mallory");
        const signed = await KI.signPdf(PDF, {
            privateKey: alice.privateKey,
            certDer: alice.certDer,
            signer: "alice"
        });
        const result = await KI.verifyPdf(signed.bytes, { certDer: mallory.certDer });
        expect(result.valid).toBe(false);
        expect(result.reason).toMatch(/sender/i);
    });

    it("rejects a PDF without an embedded signature", async () => {
        const result = await KI.verifyPdf(PDF);
        expect(result.valid).toBe(false);
        expect(result.reason).toMatch(/no embedded signature/i);
    });
});
