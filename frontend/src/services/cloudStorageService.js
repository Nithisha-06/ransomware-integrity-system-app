/**
 * Cloud Storage Client Service — Pinata / IPFS
 *
 * Transport: multipart/form-data via the browser's native FormData API.
 *
 * The browser automatically sets:
 *   Content-Type: multipart/form-data; boundary=<generated-boundary>
 *
 * DO NOT manually set Content-Type on the fetch request — the browser
 * must generate the correct boundary string.
 *
 * The Pinata JWT is NEVER in this file.
 * All secrets live in .env, read exclusively by the Node.js backend.
 */

import { isValidIpfsCid } from "./blockchainService";

const BACKEND_API_URL = "http://localhost:5001";
const LOCAL_EVIDENCE_STORE_KEY = "aegischain_cloud_evidence_v1";

// ─── Local cache helpers ──────────────────────────────────────────────────────

export function getLocalCachedEvidence() {
  if (typeof localStorage === "undefined") return [];
  try {
    const raw = localStorage.getItem(LOCAL_EVIDENCE_STORE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) return parsed;
    }
  } catch (e) {
    console.warn("Could not read local evidence cache:", e);
  }
  return [];
}

export function saveLocalCachedEvidence(records) {
  if (typeof localStorage === "undefined") return;
  try {
    localStorage.setItem(LOCAL_EVIDENCE_STORE_KEY, JSON.stringify(records));
  } catch (e) {
    console.error("Failed to persist evidence cache:", e);
  }
}

// ─── Utilities ────────────────────────────────────────────────────────────────

export function generateUniqueEvidenceId(additionalRecords = []) {
  const year = new Date().getFullYear();
  const prefix = `EV-${year}-`;
  const cached = getLocalCachedEvidence();
  const all = [...cached, ...additionalRecords];
  let max = 0;
  all.forEach((r) => {
    if (r?.evidenceId?.startsWith(prefix)) {
      const n = parseInt(r.evidenceId.replace(prefix, ""), 10);
      if (!isNaN(n) && n > max) max = n;
    }
  });
  return `${prefix}${String(max + 1).padStart(4, "0")}`;
}

export function formatBytes(bytes) {
  if (!bytes || bytes === 0) return "0 Bytes";
  const k = 1024;
  const sizes = ["Bytes", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
}

// ─── Main Upload Function ─────────────────────────────────────────────────────

/**
 * Uploads an evidence file to Pinata IPFS via the secure backend endpoint.
 *
 * What this function does:
 *  1. Validate file selection
 *  2. Build FormData with:
 *       - "file" → the native File object (browser sends it as binary multipart)
 *  3. POST to /api/pinata/upload WITHOUT setting Content-Type
 *     (browser auto-adds: multipart/form-data; boundary=<uuid>)
 *  4. Backend (busboy) parses the multipart, pins to Pinata, returns real CID
 *  5. Store the evidence record in localStorage and return it
 *
 * @param {{ file: File }} params
 * @returns {Promise<Object>} Evidence record with real CID
 */
export async function uploadEvidenceToCloud({ file }) {
  // ── Validate ──────────────────────────────────────────────────────────────
  if (!file) throw new Error("No file selected for upload.");
  if (typeof file.size === "number" && file.size === 0)
    throw new Error("Cannot upload an empty file (0 bytes).");

  // ── FormData ──────────────────────────────────────────────────────────────
  // CRITICAL: Do NOT set Content-Type on the fetch call.
  // The browser MUST set it automatically so the boundary is included.
  const formData = new FormData();
  formData.append("file", file, file.name);      // field name must be "file"

  // ── POST to backend ───────────────────────────────────────────────────────
  let serverResponse;
  try {
    const res = await fetch(`${BACKEND_API_URL}/api/pinata/upload`, {
      method: "POST",
      body: formData
      // ← NO headers object here — browser adds Content-Type with boundary automatically
    });

    if (!res.ok) {
      let errMsg = `Backend HTTP ${res.status}`;
      try {
        const errJson = await res.json();
        errMsg = errJson.error || errMsg;
      } catch (_) {}
      throw new Error(errMsg);
    }

    serverResponse = await res.json();
  } catch (fetchErr) {
    const msg = fetchErr.message || "";
    if (
      msg.includes("Failed to fetch") ||
      msg.includes("NetworkError") ||
      msg.includes("net::ERR") ||
      msg.includes("ECONNREFUSED") ||
      msg.includes("Cannot reach")
    ) {
      throw new Error(
        "Cannot reach the backend server. Make sure it is running:\n  npm run backend"
      );
    }
    throw fetchErr;
  }

  if (!serverResponse.success) {
    throw new Error(serverResponse.error || "Upload failed on the server.");
  }

  const srv = serverResponse.evidence;
  if (!srv?.evidenceId) {
    throw new Error("Upload succeeded without an evidence ID from the backend.");
  }
  if (!isValidIpfsCid(srv.cid)) {
    throw new Error("Pinata returned an invalid IPFS CID. The file cannot be registered on Ethereum.");
  }

  // ── Build local evidence record ───────────────────────────────────────────
  const now = Math.floor(Date.now() / 1000);
  const evidenceRecord = {
    evidenceId: srv.evidenceId,
    originalFileName: file.name,
    sha256Hash: srv.sha256Hash,
    fileSize: formatBytes(file.size),
    rawBytesSize: file.size,
    fileType: file.type || "application/octet-stream",
    cid: srv.cid,
    ipfsGatewayUrl: srv.ipfsGatewayUrl || null,
    cloudStoragePath: srv.cloudStoragePath || `ipfs://${srv.cid}`,
    storageBucket: "Pinata IPFS",
    storageProvider: srv.storageProvider || "Pinata IPFS",
    uploadTimestamp: srv.uploadTimestamp || now,
    uploadTimeString:
      srv.uploadTimeString || new Date(now * 1000).toLocaleString(),
    cloudStorageStatus: srv.cid?.startsWith("LOCAL-VAULT")
      ? "Saved to Local Vault"
      : "Pinned to IPFS ✓",
    blockchainReady: srv.blockchainReady !== false,
    blockchainRegistered: false,
    analysisReport: srv.analysisReport || null
  };

  // ── Persist locally ───────────────────────────────────────────────────────
  const cached = getLocalCachedEvidence();
  saveLocalCachedEvidence([
    evidenceRecord,
    ...cached.filter((r) => r.evidenceId !== evidenceRecord.evidenceId)
  ]);

  return evidenceRecord;
}

// ─── Fetch all uploaded evidence ──────────────────────────────────────────────

export async function fetchAllUploadedEvidence() {
  try {
    const res = await fetch(`${BACKEND_API_URL}/api/evidence`);
    if (res.ok) {
      const data = await res.json();
      if (data.success && Array.isArray(data.records)) return data.records;
    }
  } catch (_) {}
  return getLocalCachedEvidence();
}
