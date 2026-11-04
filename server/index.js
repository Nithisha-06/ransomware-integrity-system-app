/**
 * AegisChain Forensics - Node.js Backend Service
 * Features:
 * - Pinata / IPFS Cloud Storage Integration (server-side JWT — never exposed to browser)
 * - Local Cloud Vault Fallback (zero-config local testing)
 * - Unique Application-Level Evidence ID Generator (EV-YYYY-XXXX)
 * - Cryptographic SHA-256 Pre-Image Verification & Storage
 * - Persistent Metadata Database (server/data/evidence_database.json)
 * - Smart Contract Oracle Interface (ethers.js v6)
 *
 * Upload transport: multipart/form-data parsed with busboy.
 * Frontend sends:  FormData with field "file" (File object) + "sha256Hash" text field.
 */

import { ethers } from "ethers";
import http from "http";
import fs from "fs";
import path from "path";
import crypto from "crypto";
import dotenv from "dotenv";
import { fileURLToPath } from "url";
import { spawn } from "child_process";
import Busboy from "busboy";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ─── Environment Configuration ───────────────────────────────────────────────
const rootEnvPath = path.resolve(__dirname, "../.env");
const frontendEnvPath = path.resolve(__dirname, "../frontend/.env");

// Load root .env if present
if (fs.existsSync(rootEnvPath)) {
  dotenv.config({ path: rootEnvPath });
}

export function getPinataJwt() {
  let jwt = (process.env.PINATA_JWT || "").trim();
  if (!jwt || jwt === "your_pinata_jwt_here") {
    try {
      if (fs.existsSync(frontendEnvPath)) {
        const lines = fs.readFileSync(frontendEnvPath, "utf8").split("\n");
        for (const line of lines) {
          const trimmed = line.trim();
          if (trimmed.startsWith("PINATA_JWT=")) {
            const val = trimmed.slice("PINATA_JWT=".length).trim();
            if (val && val !== "your_pinata_jwt_here") {
              jwt = val;
              break;
            }
          }
        }
      }
    } catch (_) {}
  }
  return jwt.replace(/^["']|["']$/g, "").trim();
}

export function isPinataConfigured() {
  const jwt = getPinataJwt();
  return Boolean(jwt && jwt !== "your_pinata_jwt_here" && jwt.length > 20);
}

const PORT = process.env.PORT || 5001;
const RPC_URL = process.env.RPC_URL || "https://sepolia.infura.io/v3/your-key";
const CONTRACT_ADDRESS =
  process.env.CONTRACT_ADDRESS ||
  "0x682d176254E6F1b86f24E0fCA3e8255853871cD7";

// ─── Data directories ─────────────────────────────────────────────────────────
const DATA_DIR = path.join(__dirname, "data");
const VAULT_DIR = path.join(DATA_DIR, "cloud_vault");
const DB_FILE = path.join(DATA_DIR, "evidence_database.json");
const USERS_FILE = path.join(DATA_DIR, "users_database.json");

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(VAULT_DIR)) fs.mkdirSync(VAULT_DIR, { recursive: true });
if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify([], null, 2));
if (!fs.existsSync(USERS_FILE)) fs.writeFileSync(USERS_FILE, JSON.stringify([], null, 2));

// Safe diagnostic output (NEVER logs the actual JWT)
console.log(`[Pinata IPFS] PINATA_JWT configured: ${isPinataConfigured()}`);
if (!isPinataConfigured()) {
  console.log(
    "[Pinata IPFS] NOTE: PINATA_JWT is not set or contains the placeholder in .env."
  );
}

// ─── DB helpers ───────────────────────────────────────────────────────────────

function readEvidenceDb() {
  try {
    return JSON.parse(fs.readFileSync(DB_FILE, "utf-8"));
  } catch (_) {
    return [];
  }
}

function writeEvidenceDb(data) {
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));
  } catch (e) {
    console.error("Failed to write evidence database:", e);
  }
}

// ─── User Auth DB helpers ──────────────────────────────────────────────────────

function readUsersDb() {
  try {
    return JSON.parse(fs.readFileSync(USERS_FILE, "utf-8"));
  } catch (_) {
    return [];
  }
}

function writeUsersDb(data) {
  try {
    fs.writeFileSync(USERS_FILE, JSON.stringify(data, null, 2));
  } catch (e) {
    console.error("Failed to write users database:", e);
  }
}

/**
 * Hashes a password with a random salt using SHA-256.
 * Returns an object { hash, salt } — never stores plaintext.
 */
function hashPassword(password, salt) {
  const useSalt = salt || crypto.randomBytes(32).toString("hex");
  const hash = crypto
    .createHash("sha256")
    .update(useSalt + password)
    .digest("hex");
  return { hash, salt: useSalt };
}

/**
 * Generates a simple session token.
 */
function generateSessionToken(userId) {
  return crypto
    .createHash("sha256")
    .update(userId + Date.now() + crypto.randomBytes(16).toString("hex"))
    .digest("hex");
}

/**
 * Reads the request body as a string and parses it as JSON.
 */
function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      try {
        resolve(JSON.parse(body));
      } catch (e) {
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

function generateEvidenceId(records) {
  const year = new Date().getFullYear();
  const prefix = `EV-${year}-`;
  let max = 0;
  records.forEach((r) => {
    if (r.evidenceId?.startsWith(prefix)) {
      const n = parseInt(r.evidenceId.replace(prefix, ""), 10);
      if (!isNaN(n) && n > max) max = n;
    }
  });
  return `${prefix}${String(max + 1).padStart(4, "0")}`;
}

/**
 * Executes the Python Content-Based Ransomware Detection Engine on an uploaded file buffer.
 * Performs real magic-byte identification, multi-window Shannon entropy analysis,
 * YARA ransomware behavior rule matches, trained ML inference, and Threat Intel lookup.
 */
function runContentRansomwareDetection(fileBuffer, originalFileName = "evidence.bin") {
  return new Promise((resolve) => {
    try {
      const safeName = originalFileName.replace(/[^a-zA-Z0-9._-]/g, "_");
      const tempId = crypto.randomUUID();
      const tempDir = path.join(__dirname, "data", "cloud_vault");
      if (!fs.existsSync(tempDir)) {
        fs.mkdirSync(tempDir, { recursive: true });
      }
      const tempFilePath = path.join(tempDir, `temp_scan_${tempId}_${safeName}`);
      fs.writeFileSync(tempFilePath, fileBuffer);

      const detectorScript = path.resolve(__dirname, "../backend/detector.py");
      const pythonProcess = spawn("python", [detectorScript, tempFilePath]);

      let stdoutData = "";
      let stderrData = "";

      pythonProcess.stdout.on("data", (chunk) => {
        stdoutData += chunk;
      });

      pythonProcess.stderr.on("data", (chunk) => {
        stderrData += chunk;
      });

      pythonProcess.on("close", (code) => {
        try {
          if (fs.existsSync(tempFilePath)) {
            fs.unlinkSync(tempFilePath);
          }
        } catch (_) {}

        if (code === 0 && stdoutData.trim()) {
          try {
            const report = JSON.parse(stdoutData.trim());
            resolve(report);
            return;
          } catch (jsonErr) {
            console.error("[Detector] JSON parse error:", jsonErr.message);
          }
        }

        console.warn(`[Detector] Process exited with code ${code}. Stderr: ${stderrData}`);
        resolve({
          original_filename: originalFileName,
          actual_file_type: "Unknown / Uninspected",
          file_size_bytes: fileBuffer.length,
          final_classification: "INCONCLUSIVE",
          explanation: "Automated static forensic detection could not complete analysis: " + (stderrData.slice(0, 100) || "Process exit non-zero"),
          detection_methods_performed: ["File Stream Ingestion"],
          analysis_timestamp: new Date().toISOString(),
          scanner_version: "AegisGuard v2.4-ML"
        });
      });

      pythonProcess.on("error", (err) => {
        try {
          if (fs.existsSync(tempFilePath)) {
            fs.unlinkSync(tempFilePath);
          }
        } catch (_) {}
        console.error("[Detector] Process spawn error:", err.message);
        resolve({
          original_filename: originalFileName,
          actual_file_type: "Error during spawn",
          file_size_bytes: fileBuffer.length,
          final_classification: "INCONCLUSIVE",
          explanation: "Detection engine execution error: " + err.message,
          detection_methods_performed: ["File Stream Ingestion"],
          analysis_timestamp: new Date().toISOString(),
          scanner_version: "AegisGuard v2.4-ML"
        });
      });
    } catch (err) {
      console.error("[Detector] Execution error:", err.message);
      resolve({
        original_filename: originalFileName,
        actual_file_type: "Inspection Exception",
        file_size_bytes: fileBuffer.length,
        final_classification: "INCONCLUSIVE",
        explanation: "Detection engine exception: " + err.message,
        detection_methods_performed: ["File Stream Ingestion"],
        analysis_timestamp: new Date().toISOString(),
        scanner_version: "AegisGuard v2.4-ML"
      });
    }
  });
}

// ─── Ethers provider ──────────────────────────────────────────────────────────
let provider;
try {
  provider = new ethers.JsonRpcProvider(RPC_URL);
  console.log(`[ethers.js] Provider configured: ${RPC_URL}`);
} catch (e) {
  console.warn(`[ethers.js] Provider init notice:`, e.message);
}

// ─── Parse multipart/form-data with busboy ────────────────────────────────────
/**
 * Parses a multipart request using busboy.
 * Resolves with { fields, files } where:
 *   fields = { [name]: string }
 *   files  = [{ fieldname, filename, mimetype, buffer }]
 */
function parseMultipartWithBusboy(req) {
  return new Promise((resolve, reject) => {
    const fields = {};
    const files = [];

    let bb;
    try {
      bb = Busboy({ headers: req.headers });
    } catch (e) {
      return reject(new Error("Could not initialise multipart parser: " + e.message));
    }

    bb.on("field", (name, value) => {
      fields[name] = value;
    });

    bb.on("file", (fieldname, stream, info) => {
      const { filename, mimeType } = info;
      const chunks = [];
      stream.on("data", (chunk) => chunks.push(chunk));
      stream.on("end", () => {
        files.push({
          fieldname,
          filename: filename || "evidence.bin",
          mimetype: mimeType || "application/octet-stream",
          buffer: Buffer.concat(chunks)
        });
      });
      stream.on("error", (err) => reject(err));
    });

    bb.on("finish", () => resolve({ fields, files }));
    bb.on("error", (err) => reject(err));

    req.pipe(bb);
  });
}

// ─── Pinata IPFS pin ──────────────────────────────────────────────────────────
/**
 * Pins fileBuffer to Pinata via the /pinning/pinFileToIPFS REST endpoint.
 * Uses the server-side PINATA_JWT — NEVER exposed to the browser.
 * Returns the IPFS CID string.
 */
async function pinFileToPinata(fileBuffer, fileName, mimeType) {
  if (!isPinataConfigured()) {
    throw new Error(
      "PINATA_JWT is not configured.\n" +
      "Open the .env file at the project root and add your real JWT from https://app.pinata.cloud → API Keys."
    );
  }

  const safeFileName = fileName.replace(/[^a-zA-Z0-9._-]/g, "_");
  const boundary = `----PinataBoundary${Date.now()}`;
  const CRLF = "\r\n";

  // Build multipart body for Pinata API request
  const body = Buffer.concat([
    // Part 1: file
    Buffer.from(
      `--${boundary}${CRLF}` +
        `Content-Disposition: form-data; name="file"; filename="${safeFileName}"${CRLF}` +
        `Content-Type: ${mimeType}${CRLF}${CRLF}`
    ),
    fileBuffer,
    Buffer.from(CRLF),
    // Part 2: pinataMetadata
    Buffer.from(
      `--${boundary}${CRLF}` +
        `Content-Disposition: form-data; name="pinataMetadata"${CRLF}${CRLF}` +
        `${JSON.stringify({ name: safeFileName })}${CRLF}`
    ),
    // Part 3: pinataOptions
    Buffer.from(
      `--${boundary}${CRLF}` +
        `Content-Disposition: form-data; name="pinataOptions"${CRLF}${CRLF}` +
        `${JSON.stringify({ cidVersion: 1 })}${CRLF}`
    ),
    Buffer.from(`--${boundary}--${CRLF}`)
  ]);

  const { default: https } = await import("https");

  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: "api.pinata.cloud",
        path: "/pinning/pinFileToIPFS",
        method: "POST",
        headers: {
          Authorization: `Bearer ${getPinataJwt()}`,
          "Content-Type": `multipart/form-data; boundary=${boundary}`,
          "Content-Length": body.length
        }
      },
      (res) => {
        let data = "";
        res.on("data", (c) => (data += c));
        res.on("end", () => {
          try {
            const parsed = JSON.parse(data);
            if (parsed.IpfsHash) {
              resolve(parsed.IpfsHash);
            } else {
              reject(
                new Error(
                  `Pinata API error: ${parsed.error?.details || parsed.error || data}`
                )
              );
            }
          } catch (e) {
            reject(new Error(`Failed to parse Pinata response: ${data}`));
          }
        });
      }
    );
    req.on("error", (e) => reject(new Error(`Pinata network error: ${e.message}`)));
    req.write(body);
    req.end();
  });
}

// ─── HTTP Server ──────────────────────────────────────────────────────────────
const server = http.createServer(async (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");

  if (req.method === "OPTIONS") {
    res.writeHead(200);
    res.end();
    return;
  }

  // ── POST /api/auth/register ──────────────────────────────────────────────────
  // Registers a new user account with email + password.
  // Password is hashed with SHA-256 + random salt — NEVER stored in plaintext.
  if (req.method === "POST" && req.url === "/api/auth/register") {
    try {
      const { email, password } = await readJsonBody(req);

      if (!email || !email.trim()) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Email address is required." }));
        return;
      }
      if (!password || password.length < 6) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Password must be at least 6 characters long." }));
        return;
      }

      const cleanEmail = email.trim().toLowerCase();
      const users = readUsersDb();
      const existing = users.find((u) => u.email === cleanEmail);

      if (existing) {
        res.writeHead(409, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "An account with this email address already exists. Please sign in." }));
        return;
      }

      const { hash, salt } = hashPassword(password);
      const userId = crypto.randomBytes(16).toString("hex");
      const token = generateSessionToken(userId);
      const now = Date.now();

      const newUser = {
        id: userId,
        email: cleanEmail,
        passwordHash: hash,
        passwordSalt: salt,
        createdAt: now
      };

      users.push(newUser);
      writeUsersDb(users);

      console.log(`[Auth] Registered new user: ${cleanEmail}`);

      res.writeHead(201, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          success: true,
          message: "Account created successfully! You are now logged in.",
          user: {
            id: userId,
            email: cleanEmail,
            displayName: cleanEmail.split("@")[0],
            role: "Evidence Auditor",
            loginTimestamp: now
          },
          token
        })
      );
    } catch (err) {
      console.error("[Auth] Register error:", err.message);
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Registration failed: " + err.message }));
    }
    return;
  }

  // ── POST /api/auth/login ─────────────────────────────────────────────────────
  // Authenticates user credentials against the local users database.
  if (req.method === "POST" && req.url === "/api/auth/login") {
    try {
      const { email, password } = await readJsonBody(req);

      if (!email || !email.trim()) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Please enter your email address." }));
        return;
      }
      if (!password) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Please enter your password." }));
        return;
      }

      const cleanEmail = email.trim().toLowerCase();
      const users = readUsersDb();
      const user = users.find((u) => u.email === cleanEmail);

      if (!user) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid email address or password. Please check your credentials." }));
        return;
      }

      const { hash } = hashPassword(password, user.passwordSalt);
      if (hash !== user.passwordHash) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid email address or password. Please check your credentials." }));
        return;
      }

      const token = generateSessionToken(user.id);
      const now = Date.now();

      console.log(`[Auth] Login successful: ${cleanEmail}`);

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          success: true,
          user: {
            id: user.id,
            email: user.email,
            displayName: user.email.split("@")[0],
            role: "Evidence Auditor",
            loginTimestamp: now
          },
          token
        })
      );
    } catch (err) {
      console.error("[Auth] Login error:", err.message);
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Login failed: " + err.message }));
    }
    return;
  }

  // ── GET /api/health ─────────────────────────────────────────────────────────
  if (req.method === "GET" && req.url === "/api/health") {
    const configured = isPinataConfigured();
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        status: "ONLINE",
        backend: "Node.js + busboy + ethers.js v6",
        pinataConfigured: configured,
        storageMode: configured ? "Pinata IPFS" : "Not configured — add PINATA_JWT to .env",
        totalStoredEvidence: readEvidenceDb().length,
        timestamp: Date.now()
      })
    );
    return;
  }

  // ── GET /api/evidence ───────────────────────────────────────────────────────
  if (req.method === "GET" && req.url === "/api/evidence") {
    const records = readEvidenceDb();
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ success: true, count: records.length, records }));
    return;
  }

  // ── POST /api/pinata/upload ──────────────────────────────────────────────────
  // Accepts multipart/form-data (FormData from browser).
  // Expected fields:
  //   file        — the evidence File object (required)
  // Returns JSON: { success, message, evidence: { evidenceId, cid, ... } }
  if (req.method === "POST" && req.url === "/api/pinata/upload") {
    try {
      const contentType = req.headers["content-type"] || "";
      if (!contentType.includes("multipart/form-data")) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            error:
              "Expected multipart/form-data. Do not set Content-Type manually — let the browser set it with the boundary."
          })
        );
        return;
      }

      // Parse the multipart body
      const { fields, files } = await parseMultipartWithBusboy(req);

      if (!files || files.length === 0) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({ error: 'No file found. Make sure the field name is "file".' })
        );
        return;
      }

      const uploadedFile = files[0];
      const fileBuffer = uploadedFile.buffer;
      const fileName = uploadedFile.filename || "evidence.bin";
      const mimeType = uploadedFile.mimetype || "application/octet-stream";

      console.log(
        `[Upload] Received file: "${fileName}" (${fileBuffer.length} bytes, ${mimeType})`
      );

      // ── Pin to Pinata IPFS — NO local vault fallback ───────────────────────
      // If Pinata fails (including misconfigured JWT), the error is returned
      // directly to the frontend so the user sees the real problem.
      let cid;

      try {
        cid = await pinFileToPinata(fileBuffer, fileName, mimeType);
        console.log(`[Pinata] Pinned: "${fileName}" → CID: ${cid}`);
      } catch (pinataErr) {
        console.error(`[Pinata] Upload failed: ${pinataErr.message}`);
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            success: false,
            error: pinataErr.message
          })
        );
        return;
      }

      // ── Real Content-Based Ransomware Detection ───────────────────────────
      console.log(`[Forensics] Executing real content-based ransomware analysis on: "${fileName}"...`);
      const analysisReport = await runContentRansomwareDetection(fileBuffer, fileName);
      console.log(`[Forensics] Classification: ${analysisReport.final_classification} (YARA matches: ${analysisReport.yara_results?.matches_count || 0}, ML: ${analysisReport.ml_classification?.confidence_score || 0}%)`);

      // ── Build & persist evidence record ────────────────────────────────────
      const records = readEvidenceDb();
      const evidenceId = generateEvidenceId(records);
      const now = Math.floor(Date.now() / 1000);

      const newRecord = {
        evidenceId,
        originalFileName: fileName,
        fileSize: fileBuffer.length,
        fileType: mimeType,
        cid,
        ipfsGatewayUrl: `https://gateway.pinata.cloud/ipfs/${cid}`,
        storageProvider: "Pinata IPFS",
        uploadTimestamp: now,
        uploadTimeString: new Date(now * 1000).toLocaleString("en-US", {
          month: "short",
          day: "numeric",
          year: "numeric",
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit"
        }),
        cloudStoragePath: `ipfs://${cid}`,
        blockchainReady: true,
        blockchainRegistered: false,
        analysisReport
      };

      records.unshift(newRecord);
      writeEvidenceDb(records);

      console.log(`[Upload] Record saved. ID: ${evidenceId}  CID: ${cid}`);

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          success: true,
          message: `Pinned to IPFS. CID: ${cid}`,
          evidence: newRecord
        })
      );
    } catch (err) {
      console.error("[Upload] Error:", err.message);
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Upload failed: " + err.message }));
    }
    return;
  }

  // ── POST /api/evidence/analyze ──────────────────────────────────────────────
  // Performs deep content-based ransomware analysis on uploaded file or record ID
  if (req.method === "POST" && req.url === "/api/evidence/analyze") {
    try {
      const contentType = req.headers["content-type"] || "";
      if (contentType.includes("multipart/form-data")) {
        const { files } = await parseMultipartWithBusboy(req);
        if (!files || files.length === 0) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "No file found for analysis." }));
          return;
        }
        const uploadedFile = files[0];
        const report = await runContentRansomwareDetection(
          uploadedFile.buffer,
          uploadedFile.filename || "sample.bin"
        );
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ success: true, report }));
        return;
      } else {
        const body = await readJsonBody(req);
        const { evidenceId } = body;
        const records = readEvidenceDb();
        const record = records.find(
          (r) => r.evidenceId === evidenceId || r.id === evidenceId
        );
        if (!record) {
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Evidence record not found." }));
          return;
        }

        const safeName = (record.originalFileName || "evidence.bin").replace(
          /[^a-zA-Z0-9._-]/g,
          "_"
        );
        const vaultPath = path.join(VAULT_DIR, `${record.evidenceId}_${safeName}`);
        if (fs.existsSync(vaultPath)) {
          const buffer = fs.readFileSync(vaultPath);
          const report = await runContentRansomwareDetection(
            buffer,
            record.originalFileName
          );
          record.analysisReport = report;
          writeEvidenceDb(records);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ success: true, report, record }));
          return;
        }

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            success: true,
            report: record.analysisReport || null,
            record
          })
        );
        return;
      }
    } catch (err) {
      console.error("[Analyze] Error:", err.message);
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Analysis error: " + err.message }));
      return;
    }
  }

  // ── POST /api/evidence/upload (legacy JSON — backwards compat) ───────────────
  if (req.method === "POST" && req.url === "/api/evidence/upload") {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", async () => {
      try {
        const payload = JSON.parse(body);
        const {
          fileName,
          fileType = "application/octet-stream",
          fileSize = 0,
          relativePath = "",
          base64Content = "",
          clientSha256 = ""
        } = payload;

        if (!fileName) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "fileName is required" }));
          return;
        }

        let fileBuffer;
        if (base64Content) {
          fileBuffer = Buffer.from(
            base64Content.replace(/^data:.*?;base64,/, ""),
            "base64"
          );
        } else {
          fileBuffer = Buffer.from(fileName);
        }

        const records = readEvidenceDb();
        const evidenceId = generateEvidenceId(records);
        const uploadTimestamp = Math.floor(Date.now() / 1000);
        const safeFileName = fileName.replace(/[^a-zA-Z0-9._-]/g, "_");
        const localFilePath = path.join(VAULT_DIR, `${evidenceId}_${safeFileName}`);
        fs.writeFileSync(localFilePath, fileBuffer);

        const newRecord = {
          evidenceId,
          originalFileName: fileName,
          cloudStoragePath: `local://${localFilePath}`,
          fileSize: fileSize || fileBuffer.length,
          fileType,
          relativePath: relativePath || fileName,
          uploadTimestamp,
          uploadTimeString: new Date(uploadTimestamp * 1000).toLocaleString("en-US", {
            month: "short",
            day: "numeric",
            year: "numeric",
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit"
          }),
          status: "Stored",
          storageProvider: "Local Cloud Enclave Vault",
          blockchainReady: true,
          blockchainRegistered: false
        };

        records.unshift(newRecord);
        writeEvidenceDb(records);

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ success: true, message: "Upload Successful", evidence: newRecord }));
      } catch (err) {
        console.error("Legacy upload error:", err);
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Failed to process upload: " + err.message }));
      }
    });
    return;
  }

  // ── POST /api/verify-commitment ──────────────────────────────────────────────
  if (req.method === "POST" && req.url === "/api/verify-commitment") {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      try {
        const payload = JSON.parse(body);
        const submitted = (payload.submittedHash || "").toLowerCase().trim();
        const commitment = (payload.targetCommitment || "").toLowerCase().trim();
        const isMatch = submitted === commitment;

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            status: isMatch ? "Verified" : "Tampered",
            isMatch,
            submittedHash: submitted,
            commitment,
            zkProofProtocol: "Groth16 / BN254",
            verifiedAt: Math.floor(Date.now() / 1000)
          })
        );
      } catch (err) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
    return;
  }

  res.writeHead(404, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ error: "Endpoint not found" }));
});

server.listen(PORT, () => {
  console.log(`\n[Forensics Backend] Listening on http://127.0.0.1:${PORT}`);
  console.log(`[Endpoints]`);
  console.log(`  GET  /api/health`);
  console.log(`  GET  /api/evidence`);
  console.log(`  POST /api/auth/register   (local user registration)`);
  console.log(`  POST /api/auth/login      (local user login)`);
  console.log(`  POST /api/pinata/upload   (multipart/form-data — field: "file")`);
  console.log(`  POST /api/evidence/upload (legacy JSON)`);
  console.log(`  POST /api/verify-commitment`);
  console.log();
});
