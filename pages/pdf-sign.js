(function (root, factory) {
    const api = factory(root);
    if (typeof module === "object" && module.exports) {
        module.exports = api;
    } else {
        root.KIPdfSign = api;
    }
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
    const subtle = root.crypto.subtle;
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();

    const OID = {
        data: "1.2.840.113549.1.7.1",
        signedData: "1.2.840.113549.1.7.2",
        contentType: "1.2.840.113549.1.9.3",
        messageDigest: "1.2.840.113549.1.9.4",
        signingTime: "1.2.840.113549.1.9.5",
        sha256: "2.16.840.1.101.3.4.2.1",
        sha256WithRsa: "1.2.840.113549.1.1.11",
        commonName: "2.5.4.3",
        organizationName: "2.5.4.10",
        countryName: "2.5.4.6",
        basicConstraints: "2.5.29.19",
        keyUsage: "2.5.29.15"
    };

    const PDF_CONTENTS_BYTES = 16384;

    function concatBytes(...parts) {
        let length = 0;
        for (const part of parts) length += part.length;
        const out = new Uint8Array(length);
        let offset = 0;
        for (const part of parts) {
            out.set(part, offset);
            offset += part.length;
        }
        return out;
    }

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

    function latin1(bytes) {
        let out = "";
        const chunk = 0x8000;
        for (let i = 0; i < bytes.length; i += chunk) {
            out += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
        }
        return out;
    }

    function bytesEqual(a, b) {
        if (a.length !== b.length) return false;
        let diff = 0;
        for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
        return diff === 0;
    }

    function derLength(length) {
        if (length < 0x80) return Uint8Array.of(length);
        const parts = [];
        let n = length;
        while (n > 0) {
            parts.unshift(n & 0xff);
            n >>>= 8;
        }
        return Uint8Array.of(0x80 | parts.length, ...parts);
    }

    function tlv(tag, content) {
        const body = toBytes(content);
        return concatBytes(Uint8Array.of(tag), derLength(body.length), body);
    }

    function seq(...items) {
        return tlv(0x30, concatBytes(...items.map(toBytes)));
    }

    function setOf(...items) {
        const encoded = items.map(item => toBytes(item)).sort((a, b) => {
            const length = Math.min(a.length, b.length);
            for (let i = 0; i < length; i++) {
                if (a[i] !== b[i]) return a[i] - b[i];
            }
            return a.length - b.length;
        });
        return tlv(0x31, concatBytes(...encoded));
    }

    function context(tagNumber, content, constructed = true) {
        return tlv((constructed ? 0xa0 : 0x80) | tagNumber, content);
    }

    function integer(value) {
        let bytes;
        if (value instanceof Uint8Array) {
            bytes = value;
        } else {
            const parts = [];
            let n = Number(value);
            if (n === 0) parts.push(0);
            while (n > 0) {
                parts.unshift(n & 0xff);
                n = Math.floor(n / 256);
            }
            bytes = Uint8Array.from(parts);
        }
        if (bytes.length === 0) bytes = Uint8Array.of(0);
        if (bytes[0] & 0x80) bytes = concatBytes(Uint8Array.of(0), bytes);
        return tlv(0x02, bytes);
    }

    function oid(value) {
        const parts = String(value).split(".").map(Number);
        const out = [40 * parts[0] + parts[1]];
        for (let i = 2; i < parts.length; i++) {
            let n = parts[i];
            const stack = [n & 0x7f];
            n = Math.floor(n / 128);
            while (n > 0) {
                stack.unshift((n & 0x7f) | 0x80);
                n = Math.floor(n / 128);
            }
            out.push(...stack);
        }
        return tlv(0x06, Uint8Array.from(out));
    }

    function nullValue() {
        return Uint8Array.of(0x05, 0x00);
    }

    function bool(value) {
        return tlv(0x01, Uint8Array.of(value ? 0xff : 0x00));
    }

    function octetString(value) {
        return tlv(0x04, value);
    }

    function bitString(value, unusedBits = 0) {
        return tlv(0x03, concatBytes(Uint8Array.of(unusedBits), toBytes(value)));
    }

    function utf8String(value) {
        return tlv(0x0c, encoder.encode(String(value)));
    }

    function printableString(value) {
        return tlv(0x13, encoder.encode(String(value)));
    }

    function utcTime(date) {
        const d = new Date(date);
        const pad = n => String(n).padStart(2, "0");
        return tlv(0x17, encoder.encode(
            pad(d.getUTCFullYear() % 100) +
            pad(d.getUTCMonth() + 1) +
            pad(d.getUTCDate()) +
            pad(d.getUTCHours()) +
            pad(d.getUTCMinutes()) +
            pad(d.getUTCSeconds()) +
            "Z"
        ));
    }

    function algorithm(oidValue, withNull = true) {
        return seq(oid(oidValue), withNull ? nullValue() : new Uint8Array(0));
    }

    function randomIntegerBytes(length = 16) {
        const bytes = root.crypto.getRandomValues(new Uint8Array(length));
        bytes[0] = (bytes[0] & 0x7f) || 1;
        return bytes;
    }

    function name(cn) {
        return seq(
            setOf(seq(oid(OID.countryName), printableString("ID"))),
            setOf(seq(oid(OID.organizationName), utf8String("KI Document Portal"))),
            setOf(seq(oid(OID.commonName), utf8String(cn)))
        );
    }

    function readDer(bytes, offset = 0) {
        if (offset >= bytes.length) throw new Error("Truncated DER");
        const start = offset;
        const tag = bytes[offset++];
        let length = bytes[offset++];
        if (length === undefined) throw new Error("Truncated DER length");
        if (length & 0x80) {
            const count = length & 0x7f;
            if (count === 0 || count > 4) throw new Error("Invalid DER length");
            length = 0;
            for (let i = 0; i < count; i++) {
                if (offset >= bytes.length) throw new Error("Truncated DER length");
                length = (length * 256) + bytes[offset++];
            }
        }
        const contentStart = offset;
        const end = contentStart + length;
        if (end > bytes.length) throw new Error("Truncated DER value");
        return {
            tag,
            start,
            contentStart,
            end,
            bytes: bytes.subarray(start, end),
            content: bytes.subarray(contentStart, end)
        };
    }

    function readChildren(node) {
        const children = [];
        let offset = 0;
        while (offset < node.content.length) {
            const child = readDer(node.content, offset);
            children.push(child);
            offset = child.end;
        }
        return children;
    }

    function decodeOid(node) {
        const bytes = node.content;
        if (!bytes.length) return "";
        const values = [];
        let value = 0;
        for (let i = 0; i < bytes.length; i++) {
            value = (value * 128) + (bytes[i] & 0x7f);
            if (!(bytes[i] & 0x80)) {
                values.push(value);
                value = 0;
            }
        }
        const first = values.shift() || 0;
        return [Math.floor(first / 40), first % 40, ...values].join(".");
    }

    function decodeString(node) {
        if (node.tag === 0x0c) return decoder.decode(node.content);
        if (node.tag === 0x13 || node.tag === 0x16) return String.fromCharCode.apply(null, node.content);
        if (node.tag === 0x1e) {
            let out = "";
            for (let i = 0; i + 1 < node.content.length; i += 2) {
                out += String.fromCharCode((node.content[i] << 8) | node.content[i + 1]);
            }
            return out;
        }
        return "";
    }

    function parseName(nameNode) {
        const attrs = {};
        for (const rdn of readChildren(nameNode)) {
            if (rdn.tag !== 0x31) continue;
            for (const atv of readChildren(rdn)) {
                if (atv.tag !== 0x30) continue;
                const parts = readChildren(atv);
                if (parts.length < 2 || parts[0].tag !== 0x06) continue;
                attrs[decodeOid(parts[0])] = decodeString(parts[1]);
            }
        }
        return attrs;
    }

    function parseUtcOrGeneralTime(node) {
        const text = String.fromCharCode.apply(null, node.content);
        if (node.tag === 0x17) {
            const year = Number(text.slice(0, 2));
            const fullYear = year >= 50 ? 1900 + year : 2000 + year;
            return new Date(Date.UTC(
                fullYear,
                Number(text.slice(2, 4)) - 1,
                Number(text.slice(4, 6)),
                Number(text.slice(6, 8) || 0),
                Number(text.slice(8, 10) || 0),
                Number(text.slice(10, 12) || 0)
            ));
        }
        if (node.tag === 0x18) {
            return new Date(Date.UTC(
                Number(text.slice(0, 4)),
                Number(text.slice(4, 6)) - 1,
                Number(text.slice(6, 8)),
                Number(text.slice(8, 10) || 0),
                Number(text.slice(10, 12) || 0),
                Number(text.slice(12, 14) || 0)
            ));
        }
        return null;
    }

    async function createSelfSignedCertificate(username, publicKeySpki, privateKey) {
        const now = new Date();
        const notBefore = new Date(now.getTime() - 24 * 60 * 60 * 1000);
        const notAfter = new Date(Date.UTC(now.getUTCFullYear() + 10, now.getUTCMonth(), now.getUTCDate()));
        const serial = integer(randomIntegerBytes(16));
        const subject = name(`KI Signer: ${username}`);
        const extensions = seq(
            seq(oid(OID.basicConstraints), bool(true), octetString(seq())),
            seq(oid(OID.keyUsage), bool(true), octetString(bitString(Uint8Array.of(0x80), 7)))
        );
        const tbs = seq(
            context(0, integer(2)),
            serial,
            algorithm(OID.sha256WithRsa),
            subject,
            seq(utcTime(notBefore), utcTime(notAfter)),
            subject,
            publicKeySpki,
            context(3, extensions)
        );
        const signature = new Uint8Array(await subtle.sign(
            { name: "RSASSA-PKCS1-v1_5" },
            privateKey,
            tbs
        ));
        const cert = seq(tbs, algorithm(OID.sha256WithRsa), bitString(signature));
        return { cert, serial, subject };
    }

    async function generateSigningMaterial(username) {
        const keyPair = await subtle.generateKey(
            {
                name: "RSASSA-PKCS1-v1_5",
                modulusLength: 2048,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: "SHA-256"
            },
            true,
            ["sign", "verify"]
        );
        const publicKeySpki = new Uint8Array(await subtle.exportKey("spki", keyPair.publicKey));
        const privateKeyPkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", keyPair.privateKey));
        const publicKeyJwk = await subtle.exportKey("jwk", keyPair.publicKey);
        const certificate = await createSelfSignedCertificate(username, publicKeySpki, keyPair.privateKey);
        const privateKey = await subtle.importKey(
            "pkcs8",
            privateKeyPkcs8,
            { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
            false,
            ["sign"]
        );
        return {
            publicKeyJwk,
            publicKeySpki,
            certDer: certificate.cert,
            privateKey,
            privateKeyPkcs8
        };
    }

    function importSigningPrivateKey(pkcs8Bytes) {
        return subtle.importKey(
            "pkcs8",
            pkcs8Bytes,
            { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
            false,
            ["sign"]
        );
    }

    function makeByteRangeArray(values) {
        return "[" + values.join(" ") + "]";
    }

    function locateSignatureBytes(bytes) {
        const text = latin1(bytes);
        const rangeMatch = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/.exec(text);
        if (!rangeMatch) throw new Error("Signature placeholder not found");
        const arrayStart = text.indexOf("[", rangeMatch.index);
        const arrayEnd = text.indexOf("]", arrayStart);
        if (arrayStart < 0 || arrayEnd < 0) throw new Error("Invalid ByteRange placeholder");

        const contentsKey = text.indexOf("/Contents", arrayEnd);
        if (contentsKey < 0) throw new Error("Signature contents not found");
        const open = text.indexOf("<", contentsKey);
        const close = text.indexOf(">", open + 1);
        if (open < 0 || close < 0) throw new Error("Invalid signature contents");

        const hex = text.slice(open + 1, close);
        if (!/^[0-9a-fA-F]*$/.test(hex)) throw new Error("Invalid signature contents encoding");

        return {
            text,
            arrayStart,
            arrayEnd,
            open,
            close,
            hexLength: hex.length
        };
    }

    async function addSignaturePlaceholder(pdfBytes, signer) {
        if (!root.PDFLib) throw new Error("PDF library is not loaded");
        const { PDFDocument, PDFHexString, PDFName, PDFString, PDFArray } = root.PDFLib;
        const document = await PDFDocument.load(pdfBytes, { updateMetadata: false });
        if (document.getPageCount() < 1) throw new Error("PDF has no pages");
        const page = document.getPage(0);
        const context = document.context;
        const placeholder = "00".repeat(PDF_CONTENTS_BYTES);
        const signatureDict = context.obj({
            Type: "Sig",
            Filter: "Adobe.PPKLite",
            SubFilter: "adbe.pkcs7.detached",
            ByteRange: [0, 0, 0, 0],
            Contents: PDFHexString.of(placeholder),
            M: PDFString.of(new Date().toISOString()),
            Name: PDFString.of(signer),
            Reason: PDFString.of("KI document signature")
        });
        const signatureRef = context.register(signatureDict);
        const fieldDict = context.obj({
            Type: "Annot",
            Subtype: "Widget",
            FT: "Sig",
            T: PDFString.of(`Signature-${Date.now()}`),
            V: signatureRef,
            F: 132,
            Rect: [0, 0, 0, 0],
            P: page.ref
        });
        const fieldRef = context.register(fieldDict);
        const annotations = page.node.lookup(PDFName.of("Annots"));
        const array = annotations instanceof PDFArray ? annotations : context.obj([]);
        array.push(fieldRef);
        page.node.set(PDFName.of("Annots"), array);
        const form = document.getForm();
        form.acroForm.addField(fieldRef);
        form.acroForm.dict.set(PDFName.of("SigFlags"), context.obj(3));
        return document.save({ useObjectStreams: false, updateFieldAppearances: false });
    }

    async function buildCms(options) {
        const now = options.signedAt || new Date();
        const signedAttributes = setOf(
            seq(oid(OID.contentType), setOf(oid(OID.data))),
            seq(oid(OID.messageDigest), setOf(octetString(options.documentHash))),
            seq(oid(OID.signingTime), setOf(utcTime(now)))
        );
        const signature = new Uint8Array(await subtle.sign(
            { name: "RSASSA-PKCS1-v1_5" },
            options.privateKey,
            signedAttributes
        ));
        const signedAttributesContent = signedAttributes.subarray(
            readDer(signedAttributes).contentStart
        );
        const signerInfo = seq(
            integer(1),
            seq(options.issuerName, options.serial),
            algorithm(OID.sha256),
            context(0, signedAttributesContent),
            algorithm(OID.sha256WithRsa),
            octetString(signature)
        );
        const signedData = seq(
            integer(1),
            setOf(algorithm(OID.sha256)),
            seq(oid(OID.data)),
            context(0, options.certDer),
            setOf(signerInfo)
        );
        return seq(oid(OID.signedData), context(0, signedData));
    }

    async function signPdf(pdfBytes, options) {
        if (!options.privateKey || !options.certDer) throw new Error("Signing key is not available");
        const certificate = parseCertificate(readDer(options.certDer));
        const issuerName = options.issuerName || certificate.issuerNode.bytes;
        const serial = options.serial || certificate.serial.bytes;
        const saved = await addSignaturePlaceholder(pdfBytes, options.signer || "unknown");
        let bytes = new Uint8Array(saved);
        let located = locateSignatureBytes(bytes);
        let byteRange = null;
        let rangeText = latin1(bytes.subarray(located.arrayStart, located.arrayEnd + 1));
        for (let attempt = 0; attempt < 8; attempt++) {
            byteRange = [0, located.open, located.close + 1, bytes.length - (located.close + 1)];
            const nextText = makeByteRangeArray(byteRange);
            if (nextText === rangeText) break;
            const oldLength = located.arrayEnd - located.arrayStart + 1;
            const delta = nextText.length - oldLength;
            const next = new Uint8Array(bytes.length + delta);
            next.set(bytes.subarray(0, located.arrayStart), 0);
            next.set(encoder.encode(nextText), located.arrayStart);
            next.set(bytes.subarray(located.arrayEnd + 1), located.arrayStart + nextText.length);
            const nextLocated = locateSignatureBytes(next);
            located = nextLocated;
            rangeText = nextText;
            bytes = next;
        }
        byteRange = [0, located.open, located.close + 1, bytes.length - (located.close + 1)];
        rangeText = makeByteRangeArray(byteRange);
        if (rangeText !== latin1(bytes.subarray(located.arrayStart, located.arrayEnd + 1))) {
            throw new Error("Could not finalize ByteRange");
        }

        const documentHash = new Uint8Array(await subtle.digest(
            "SHA-256",
            concatBytes(bytes.subarray(0, located.open), bytes.subarray(located.close + 1))
        ));
        const cms = await buildCms({
            privateKey: options.privateKey,
            certDer: options.certDer,
            issuerName,
            serial,
            documentHash,
            signedAt: options.signedAt || new Date()
        });
        const capacity = located.close - located.open - 1;
        if (cms.length * 2 > capacity) throw new Error("Signature does not fit in the PDF placeholder");
        const cmsHex = Array.from(cms, byte => byte.toString(16).padStart(2, "0")).join("").padEnd(capacity, "0");
        bytes.set(encoder.encode(cmsHex), located.open + 1);
        return {
            bytes,
            byteRange,
            documentHash,
            signedAt: options.signedAt || new Date(),
            cms
        };
    }

    function parseCertificate(certNode) {
        const top = readChildren(certNode);
        if (top.length < 3) throw new Error("Invalid certificate");
        const tbs = top[0];
        const tbsChildren = readChildren(tbs);
        let index = 0;
        let version = 1;
        if (tbsChildren[index] && tbsChildren[index].tag === 0xa0) {
            version = Number(readChildren(tbsChildren[index])[0]?.content[0] || 2) + 1;
            index++;
        }
        const serialNode = tbsChildren[index++];
        const signatureAlgorithmNode = tbsChildren[index++];
        const issuerNode = tbsChildren[index++];
        const validityNode = tbsChildren[index++];
        const subjectNode = tbsChildren[index++];
        const subjectPublicKeyInfo = tbsChildren[index++];
        const validity = readChildren(validityNode);
        const subject = parseName(subjectNode);
        const issuer = parseName(issuerNode);
        const certSignature = top[2];
        return {
            tbs,
            signatureAlgorithm: signatureAlgorithmNode,
            issuerNode,
            issuer,
            subject,
            serial: serialNode,
            notBefore: validity[0] ? parseUtcOrGeneralTime(validity[0]) : null,
            notAfter: validity[1] ? parseUtcOrGeneralTime(validity[1]) : null,
            subjectPublicKeyInfo,
            certSignature,
            version
        };
    }

    async function verifyCertificate(certificate) {
        const publicKey = await subtle.importKey(
            "spki",
            certificate.subjectPublicKeyInfo.bytes,
            { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
            false,
            ["verify"]
        );
        const signature = certificate.certSignature.content.subarray(1);
        return subtle.verify(
            { name: "RSASSA-PKCS1-v1_5" },
            publicKey,
            signature,
            certificate.tbs.bytes
        );
    }

    function parseSignedAttributes(node) {
        const attrs = {};
        for (const attr of readChildren(node)) {
            if (attr.tag !== 0x30) continue;
            const parts = readChildren(attr);
            if (parts.length < 2 || parts[0].tag !== 0x06) continue;
            const type = decodeOid(parts[0]);
            const values = readChildren(parts[1]);
            attrs[type] = values[0] || null;
        }
        return attrs;
    }

    function parseCms(cmsBytes) {
        const contentInfo = readDer(cmsBytes);
        const contentInfoChildren = readChildren(contentInfo);
        if (contentInfoChildren.length < 2) throw new Error("Invalid CMS ContentInfo");
        if (decodeOid(contentInfoChildren[0]) !== OID.signedData) throw new Error("Not a SignedData CMS");
        const signedData = readDer(contentInfoChildren[1].content);
        const children = readChildren(signedData);
        let index = 0;
        index++;
        index++;
        index++;
        let certificatesNode = null;
        let signerInfosNode = null;
        while (index < children.length) {
            const child = children[index++];
            if (child.tag === 0xa0 && !certificatesNode) certificatesNode = child;
            else if (child.tag === 0x31) signerInfosNode = child;
        }
        if (!certificatesNode || !signerInfosNode) throw new Error("CMS certificate or signer missing");
        const certificate = parseCertificate(readChildren(certificatesNode)[0]);
        const signerInfo = readChildren(signerInfosNode)[0];
        const signerParts = readChildren(signerInfo);
        let partIndex = 0;
        partIndex++;
        const sid = signerParts[partIndex++];
        partIndex++;
        const signedAttributes = signerParts[partIndex++];
        partIndex++;
        const signatureNode = signerParts[partIndex++];
        if (!signedAttributes || signedAttributes.tag !== 0xa0) throw new Error("Signed attributes missing");
        if (!signatureNode || signatureNode.tag !== 0x04) throw new Error("Signature missing");
        const signedAttributesDer = tlv(0x31, signedAttributes.content);
        const attributes = parseSignedAttributes(signedAttributes);
        return {
            certificate,
            signedAttributesDer,
            attributes,
            signature: signatureNode.content,
            sid
        };
    }

    async function verifyPdf(pdfBytes, expected = {}) {
        const bytes = toBytes(pdfBytes);
        const text = latin1(bytes);
        const rangeMatch = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/.exec(text);
        if (!rangeMatch) {
            return { valid: false, reason: "No embedded signature found" };
        }
        const ranges = rangeMatch.slice(1).map(Number);
        const [start1, length1, start2, length2] = ranges;
        if (start1 !== 0 || start2 + length2 !== bytes.length || start2 < length1) {
            return { valid: false, reason: "Invalid ByteRange" };
        }

        const contentsKey = text.indexOf("/Contents", rangeMatch.index + rangeMatch[0].length);
        if (contentsKey < 0) return { valid: false, reason: "Signature contents missing" };
        const open = text.indexOf("<", contentsKey);
        const close = text.indexOf(">", open + 1);
        if (open < 0 || close < 0) return { valid: false, reason: "Signature contents malformed" };
        if (open !== length1 || close + 1 !== start2) {
            return { valid: false, reason: "ByteRange does not cover signature contents" };
        }

        const hex = text.slice(open + 1, close);
        if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2) {
            return { valid: false, reason: "Signature contents is not valid hex" };
        }
        const cmsBytes = new Uint8Array(hex.match(/.{2}/g).map(value => parseInt(value, 16)));

        let cms;
        try {
            cms = parseCms(cmsBytes);
        } catch (error) {
            return { valid: false, reason: `CMS parse failed: ${error.message}` };
        }

        const documentHash = new Uint8Array(await subtle.digest(
            "SHA-256",
            concatBytes(bytes.subarray(start1, start1 + length1), bytes.subarray(start2, start2 + length2))
        ));
        const messageDigest = cms.attributes[OID.messageDigest];
        if (!messageDigest || messageDigest.tag !== 0x04) {
            return { valid: false, reason: "CMS messageDigest missing" };
        }
        if (!bytesEqual(messageDigest.content, documentHash)) {
            return { valid: false, reason: "Document hash does not match signature" };
        }

        let certificateValid = false;
        try {
            certificateValid = await verifyCertificate(cms.certificate);
        } catch {
            certificateValid = false;
        }
        if (!certificateValid) {
            return { valid: false, reason: "Signer certificate signature is invalid" };
        }

        const certPublicKey = await subtle.importKey(
            "spki",
            cms.certificate.subjectPublicKeyInfo.bytes,
            { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
            false,
            ["verify"]
        );
        const signatureValid = await subtle.verify(
            { name: "RSASSA-PKCS1-v1_5" },
            certPublicKey,
            cms.signature,
            cms.signedAttributesDer
        );
        if (!signatureValid) {
            return { valid: false, reason: "CMS signature is invalid" };
        }

        const signer = cms.certificate.subject[OID.commonName] || "unknown";
        const signingTimeNode = cms.attributes[OID.signingTime];
        const signedAt = signingTimeNode ? parseUtcOrGeneralTime(signingTimeNode) : null;
        const embeddedCert = extractCertificateDer(cmsBytes);
        const expectedCert = expected.certDer ? toBytes(typeof expected.certDer === "string" ? unb64(expected.certDer) : expected.certDer) : null;
        if (expectedCert && !bytesEqual(embeddedCert, expectedCert)) {
            return { valid: false, reason: "Signer certificate does not match the expected sender" };
        }

        const now = new Date();
        const expired = cms.certificate.notAfter && now > cms.certificate.notAfter;
        const notYetValid = cms.certificate.notBefore && now < cms.certificate.notBefore;
        if (expired || notYetValid) {
            return { valid: false, reason: "Signer certificate is outside its validity period" };
        }

        return {
            valid: true,
            signer,
            signedAt,
            certificateValid,
            documentHash,
            certB64: b64(embeddedCert),
            subject: cms.certificate.subject,
            issuer: cms.certificate.issuer,
            notBefore: cms.certificate.notBefore,
            notAfter: cms.certificate.notAfter,
            reason: null
        };
    }

    function extractCertificateDer(cmsBytes) {
        const contentInfo = readDer(cmsBytes);
        const contentInfoChildren = readChildren(contentInfo);
        const signedData = readDer(contentInfoChildren[1].content);
        const children = readChildren(signedData);
        for (const child of children) {
            if (child.tag === 0xa0) {
                return readChildren(child)[0].bytes;
            }
        }
        throw new Error("Certificate not found");
    }

    return {
        OID,
        PDF_CONTENTS_BYTES,
        generateSigningMaterial,
        importSigningPrivateKey,
        signPdf,
        verifyPdf,
        b64,
        unb64,
        bytesEqual
    };
});
