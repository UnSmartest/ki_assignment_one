// KIKeyStore: carries the *unlocked* private key from the sign-in/sign-up page to the
// document page, so the user doesn't have to type the password a second time.
//
// What is stored: a NON-EXTRACTABLE CryptoKey (structured-cloned into IndexedDB), the
// username it belongs to, the vault record, and a "last used" timestamp.
// What is NOT stored: the password, the KEK, or any raw/exportable key bytes.
// A non-extractable key can be *used* by page scripts (decrypt) but its bytes can never
// be read back out, not even by our own code.
(function (root) {
    const DB_NAME = "ki-keystore";
    const STORE = "keys";
    const SLOT = "current";

    // Idle timeout. Keep in sync with SESSION_TTL_MS in auth.js (30 min): the key should
    // never outlive the server session that it is paired with.
    const IDLE_TTL_MS = 30 * 60 * 1000;

    function openDb() {
        return new Promise((resolve, reject) => {
            const req = root.indexedDB.open(DB_NAME, 1);
            req.onupgradeneeded = () => req.result.createObjectStore(STORE);
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => reject(req.error);
        });
    }

    // Runs one request and resolves only after the transaction has committed, so callers
    // can safely navigate away right after `await`.
    async function run(mode, fn) {
        const db = await openDb();
        try {
            return await new Promise((resolve, reject) => {
                const tx = db.transaction(STORE, mode);
                const req = fn(tx.objectStore(STORE));
                tx.oncomplete = () => resolve(req.result);
                tx.onerror = () => reject(tx.error);
                tx.onabort = () => reject(tx.error);
            });
        } finally {
            db.close();
        }
    }

    // Every method fails soft. If IndexedDB is unavailable (some private modes) the app
    // simply falls back to asking for the password on the document page.

    async function save({ username, privateKey, signingPrivateKey, vault }) {
        try {
            await run("readwrite", s => s.put({ username, privateKey, signingPrivateKey, vault, lastUsed: Date.now() }, SLOT));
            return true;
        } catch (e) {
            console.warn("KIKeyStore.save failed:", e);
            return false;
        }
    }

    // Returns { privateKey, vault } or null. Refreshes the idle timer on success.
    async function load(username) {
        try {
            const rec = await run("readonly", s => s.get(SLOT));
            if (!rec) return null;
            const expired = Date.now() - rec.lastUsed > IDLE_TTL_MS;
            if (expired || rec.username !== username) {
                await clear();
                return null;
            }
            rec.lastUsed = Date.now();
            await run("readwrite", s => s.put(rec, SLOT));
            return {
                privateKey: rec.privateKey,
                signingPrivateKey: rec.signingPrivateKey || null,
                vault: rec.vault
            };
        } catch (e) {
            console.warn("KIKeyStore.load failed:", e);
            return null;
        }
    }

    async function clear() {
        try {
            await run("readwrite", s => s.delete(SLOT));
        } catch (e) {
            console.warn("KIKeyStore.clear failed:", e);
        }
    }

    root.KIKeyStore = { save, load, clear, IDLE_TTL_MS };
})(typeof globalThis !== "undefined" ? globalThis : this);
