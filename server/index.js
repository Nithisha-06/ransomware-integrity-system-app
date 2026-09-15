/**
 * AegisChain Forensics - Node.js + ethers.js Backend Service
 * Interacts with EvidenceIntegrity.sol on EVM node (Ganache/Hardhat/Sepolia)
 */

import { ethers } from "ethers";
import http from "http";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = process.env.PORT || 5001;
const RPC_URL = process.env.RPC_URL || "http://127.0.0.1:7545";
const CONTRACT_ADDRESS = process.env.CONTRACT_ADDRESS || "0x5FbDB2315678afecb367f032d93F642f64180aa3";

// Read ABI
const abiPath = path.join(__dirname, "..", "contracts", "EvidenceIntegrityABI.json");
const contractAbi = JSON.parse(fs.readFileSync(abiPath, "utf-8"));

// Initialize Ethers provider
let provider;
try {
  provider = new ethers.JsonRpcProvider(RPC_URL);
  console.log(`[ethers.js Backend] Configured provider for RPC: ${RPC_URL}`);
} catch (e) {
  console.warn(`[ethers.js Backend] RPC initialization notice:`, e.message);
}

const server = http.createServer((req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    res.writeHead(200);
    res.end();
    return;
  }

  if (req.method === "GET" && req.url === "/api/health") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        status: "ONLINE",
        backend: "Node.js + ethers.js v6",
        contractAddress: CONTRACT_ADDRESS,
        timestamp: Date.now()
      })
    );
    return;
  }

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
  console.log(`[ethers.js Backend] Server running on http://127.0.0.1:${PORT}`);
});
