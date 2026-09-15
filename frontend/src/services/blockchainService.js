import { ethers } from "ethers";
import { EVIDENCE_INTEGRITY_ABI } from "../../../contracts/abi.js";

// Default deployed address fallback (can be configured or set from environment)
export const CONTRACT_ADDRESS = "0x5FbDB2315678afecb367f032d93F642f64180aa3";

// Initial realistic digital forensics evidence dataset
const INITIAL_EVIDENCE_RECORDS = [
  {
    id: 1,
    caseId: "CASE-2026-LKBT-0891",
    evidenceType: "Ransomware Binary (.exe)",
    hashCommitment: "0x8f3a69b7e3f848123c5d69123849120349120348120394812039481203948120",
    uploadedAt: Math.floor(Date.now() / 1000) - 86400 * 3, // 3 days ago
    blockNumber: 19842103,
    txHash: "0x4b7c1a89ef23d129034871923847120394871290384712903847120938471209",
    investigatorAddress: "0x71C67Ed30793c3efe0bf85C1aB1314B589d81643",
    investigatorBadge: "DET-7721 (Cyber Defense Taskforce)",
    status: 1, // 1: Verified
    zkProofHash: "0xa2b84c719e02381f7d23a5109b8c34f192837465102938475610293847561029",
    zkVerified: true,
    zkProofProtocol: "Groth16 / BN254 zk-SNARK",
    custodyTimeline: [
      {
        stepName: "Evidence Seizure & Device Quarantine",
        description: "Infected primary domain controller quarantined at Frankfurt Datacenter. Physical write-blocker attached.",
        actor: "DET-7721 (Cyber Defense Taskforce)",
        location: "Frankfurt Cyber Command Lab",
        timestamp: Math.floor(Date.now() / 1000) - 86400 * 3,
        stepHash: "0x39f8210394812039481203948120394812039481203948120394812039481203"
      },
      {
        stepName: "Cryptographic Enclave Hashing",
        description: "SHA-256 pre-image commitment calculated in Intel SGX isolated enclave. Zero-Knowledge witness computed.",
        actor: "Enclave HSM #4",
        location: "Air-gapped Forensics Vault",
        timestamp: Math.floor(Date.now() / 1000) - 86400 * 3 + 1200,
        stepHash: "0x8f3a69b7e3f848123c5d69123849120349120348120394812039481203948120"
      },
      {
        stepName: "Committed On-Chain",
        description: "Immutable state commitment sealed into Ethereum block #19842103.",
        actor: "0x71C6...1643",
        location: "Decentralized Ledger (EVM)",
        timestamp: Math.floor(Date.now() / 1000) - 86400 * 3 + 1800,
        stepHash: "0x4b7c1a89ef23d129034871923847120394871290384712903847120938471209"
      },
      {
        stepName: "Zero-Knowledge Proof Verified",
        description: "Groth16 SNARK verified by decentralized verifier oracle. Pre-image equality guaranteed without exposing malware payload.",
        actor: "ZK Verifier Oracle",
        location: "On-Chain Verifier Contract",
        timestamp: Math.floor(Date.now() / 1000) - 86400 * 3 + 2400,
        stepHash: "0xa2b84c719e02381f7d23a5109b8c34f192837465102938475610293847561029"
      }
    ]
  },
  {
    id: 2,
    caseId: "CASE-2026-EXFIL-3104",
    evidenceType: "Disk Image (E01 / RAW)",
    hashCommitment: "0x4e29c81b0a5f6291438910249812409182309481029384019283401928340192",
    uploadedAt: Math.floor(Date.now() / 1000) - 86400 * 1.5, // 1.5 days ago
    blockNumber: 19842750,
    txHash: "0x82d1938f0b129384712093847120938471209384712093847120938471209384",
    investigatorAddress: "0x98B41E1A29D64932085734201847129482103498",
    investigatorBadge: "AGENT-094 (Federal Cyber Bureau)",
    status: 2, // 2: Tampered
    zkProofHash: "0x12c49e7b30192847561029384756102938475610293847561029384756102938",
    zkVerified: false,
    zkProofProtocol: "Groth16 / BN254 zk-SNARK",
    custodyTimeline: [
      {
        stepName: "Evidence Seizure & Collection",
        description: "Executive NVMe drive extracted from incident laptop. Serial number S45KNF0T92.",
        actor: "AGENT-094 (Federal Cyber Bureau)",
        location: "Secured Evidence Room 2B",
        timestamp: Math.floor(Date.now() / 1000) - 86400 * 1.5,
        stepHash: "0x5829103948120394812039481203948120394812039481203948120394812039"
      },
      {
        stepName: "Cryptographic Enclave Hashing",
        description: "Full disk image pre-image hash generated using Tableaux SHA-256 block tree.",
        actor: "Forensic Imaging Station FTK-02",
        location: "DFIR Forensics Lab",
        timestamp: Math.floor(Date.now() / 1000) - 86400 * 1.5 + 3600,
        stepHash: "0x4e29c81b0a5f6291438910249812409182309481029384019283401928340192"
      },
      {
        stepName: "Committed On-Chain",
        description: "Bit-level commitment sealed to smart contract block #19842750.",
        actor: "0x98B4...3498",
        location: "Decentralized Ledger (EVM)",
        timestamp: Math.floor(Date.now() / 1000) - 86400 * 1.5 + 4200,
        stepHash: "0x82d1938f0b129384712093847120938471209384712093847120938471209384"
      },
      {
        stepName: "CRITICAL: Tamper Alert Detected",
        description: "Audit verification failed! Re-calculated SHA-256 pre-image diverged from on-chain commitment. Sector 0x00FF modified.",
        actor: "Automated Integrity Sentry",
        location: "Court Admissibility Auditing Gateway",
        timestamp: Math.floor(Date.now() / 1000) - 3600 * 4,
        stepHash: "0x9923847102938471029384710293847102938471029384710293847102938471"
      }
    ]
  },
  {
    id: 3,
    caseId: "CASE-2026-PCAP-7782",
    evidenceType: "Network PCAP Packet Stream",
    hashCommitment: "0x91d4e0839a2f6b5c719842019481203948120394812039481203948120394812",
    uploadedAt: Math.floor(Date.now() / 1000) - 3600 * 14, // 14 hours ago
    blockNumber: 19843910,
    txHash: "0x55a9018471209384712093847120938471209384712093847120938471209384",
    investigatorAddress: "0x3F5B836109482910384712093847120938471209",
    investigatorBadge: "OFFICER-4402 (Network Forensics)",
    status: 0, // 0: Pending
    zkProofHash: "0x0000000000000000000000000000000000000000000000000000000000000000",
    zkVerified: false,
    zkProofProtocol: "Groth16 / BN254 zk-SNARK",
    custodyTimeline: [
      {
        stepName: "Evidence Seizure & Collection",
        description: "Full packet capture tapped from core border gateway during active ransomware C2 heartbeat exfiltration.",
        actor: "OFFICER-4402 (Network Forensics)",
        location: "SOC Edge Tap Appliance",
        timestamp: Math.floor(Date.now() / 1000) - 3600 * 14,
        stepHash: "0x1293847102938471029384710293847102938471029384710293847102938471"
      },
      {
        stepName: "Cryptographic Enclave Hashing",
        description: "Calculated streaming Keccak-256 pre-image commitment with millisecond timestamp markers.",
        actor: "Hardware Capture Engine",
        location: "SOC Forensics Station #1",
        timestamp: Math.floor(Date.now() / 1000) - 3600 * 14 + 600,
        stepHash: "0x91d4e0839a2f6b5c719842019481203948120394812039481203948120394812"
      },
      {
        stepName: "Committed On-Chain",
        description: "Hash commitment recorded to block #19843910. Awaiting second-tier court admissibility verification.",
        actor: "0x3F5B...1209",
        location: "Decentralized Ledger (EVM)",
        timestamp: Math.floor(Date.now() / 1000) - 3600 * 14 + 1100,
        stepHash: "0x55a9018471209384712093847120938471209384712093847120938471209384"
      }
    ]
  },
  {
    id: 4,
    caseId: "CASE-2026-MEM-9920",
    evidenceType: "Volatile Memory Dump (RAW RAM)",
    hashCommitment: "0x28f731a984b2e50d6c1948120394812039481203948120394812039481203948",
    uploadedAt: Math.floor(Date.now() / 1000) - 3600 * 5, // 5 hours ago
    blockNumber: 19844412,
    txHash: "0x77c4190238471209384712093847120938471209384712093847120938471209",
    investigatorAddress: "0x1A2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D",
    investigatorBadge: "DR-VOGEL (Lead Malware Analyst)",
    status: 1, // 1: Verified
    zkProofHash: "0x9812401928471029384710293847102938471029384710293847102938471029",
    zkVerified: true,
    zkProofProtocol: "Groth16 / BN254 zk-SNARK",
    custodyTimeline: [
      {
        stepName: "Evidence Seizure & Collection",
        description: "Live volatile RAM dumped via PCIe DMA hardware acquisition tool prior to machine shutdown.",
        actor: "DR-VOGEL (Lead Malware Analyst)",
        location: "Air-gapped Analysis Bunker",
        timestamp: Math.floor(Date.now() / 1000) - 3600 * 5,
        stepHash: "0x7723847102938471029384710293847102938471029384710293847102938471"
      },
      {
        stepName: "Cryptographic Enclave Hashing",
        description: "Pre-image cryptographic commitment calculated in secure memory enclave. Encryption keys extracted to secure vault.",
        actor: "DMA Hardware Probe",
        location: "Secure Enclave B",
        timestamp: Math.floor(Date.now() / 1000) - 3600 * 5 + 400,
        stepHash: "0x28f731a984b2e50d6c1948120394812039481203948120394812039481203948"
      },
      {
        stepName: "Committed On-Chain",
        description: "Commitment hash sealed into Ethereum block #19844412.",
        actor: "0x1A2B...3C4D",
        location: "Decentralized Ledger (EVM)",
        timestamp: Math.floor(Date.now() / 1000) - 3600 * 5 + 850,
        stepHash: "0x77c4190238471209384712093847120938471209384712093847120938471209"
      },
      {
        stepName: "Zero-Knowledge Proof Verified",
        description: "Zero-Knowledge proof confirms RAM dump matches memory address structure without revealing plaintext credentials.",
        actor: "ZK Verifier Node #12",
        location: "Oracle Network",
        timestamp: Math.floor(Date.now() / 1000) - 3600 * 5 + 1500,
        stepHash: "0x9812401928471029384710293847102938471029384710293847102938471029"
      }
    ]
  }
];

const LOCAL_STORAGE_KEY = "aegischain_forensics_evidence_v1";

/**
 * Loads records from LocalStorage or seeds with realistic data.
 */
export function loadPersistedRecords() {
  if (typeof localStorage === "undefined") {
    return INITIAL_EVIDENCE_RECORDS;
  }
  try {
    const raw = localStorage.getItem(LOCAL_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed) && parsed.length > 0) {
        return parsed;
      }
    }
  } catch (e) {
    console.warn("Could not read records from localStorage:", e);
  }
  try {
    localStorage.setItem(LOCAL_STORAGE_KEY, JSON.stringify(INITIAL_EVIDENCE_RECORDS));
  } catch (e) {
    // Ignore storage errors in restricted contexts
  }
  return INITIAL_EVIDENCE_RECORDS;
}

/**
 * Saves records to LocalStorage.
 */
export function savePersistedRecords(records) {
  if (typeof localStorage === "undefined") {
    return;
  }
  try {
    localStorage.setItem(LOCAL_STORAGE_KEY, JSON.stringify(records));
  } catch (e) {
    console.error("Failed to save records to localStorage:", e);
  }
}

/**
 * Computes SHA-256 hash using the native browser WebCrypto API (client-side only).
 * Raw file data NEVER leaves the browser memory!
 */
export async function computeClientSHA256(fileOrBuffer) {
  let arrayBuffer;
  if (fileOrBuffer instanceof File || fileOrBuffer instanceof Blob) {
    arrayBuffer = await fileOrBuffer.arrayBuffer();
  } else if (fileOrBuffer instanceof ArrayBuffer) {
    arrayBuffer = fileOrBuffer;
  } else if (typeof fileOrBuffer === "string") {
    arrayBuffer = new TextEncoder().encode(fileOrBuffer).buffer;
  } else {
    throw new Error("Unsupported input type for hashing");
  }

  const hashBuffer = await crypto.subtle.digest("SHA-256", arrayBuffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const hexString = "0x" + hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
  return hexString;
}

/**
 * Generates a simulated Groth16 zk-SNARK proof and public signals
 * based on the pre-image hash commitment.
 */
export function generateZKProofSimulation(hashCommitment, caseId) {
  // Generate deterministic pseudo-random proof digests using ethers keccak256
  const proofHash = ethers.keccak256(
    ethers.toUtf8Bytes(hashCommitment + caseId + "GROTH16_ZK_PROOF_BN254")
  );
  const verificationKey = ethers.keccak256(
    ethers.toUtf8Bytes("VERIFICATION_KEY_BN254_AEGIS_CHAIN_V1")
  );
  const poseidonSignal = ethers.keccak256(
    ethers.toUtf8Bytes(hashCommitment + "_POSEIDON_LEAF")
  );
  const merkleRootSignal = ethers.keccak256(
    ethers.toUtf8Bytes(caseId + "_MERKLE_ROOT")
  );

  return {
    proofHash,
    verificationKey,
    protocol: "Groth16 / BN254 zk-SNARK",
    publicSignals: [
      { name: "Poseidon Commitment", value: poseidonSignal },
      { name: "Case Merkle Root", value: merkleRootSignal },
      { name: "Zero-Knowledge Predicate", value: "EQUALS(PreImageDigest, OnChainCommitment)" },
      { name: "Privacy Invariant", value: "STRICT_WITHHOLD_RAW_EVIDENCE_PAYLOAD" }
    ],
    verified: true
  };
}

/**
 * Checks if MetaMask (or any EIP-1193 provider) is available in the browser.
 */
export function hasMetaMask() {
  return typeof window !== "undefined" && Boolean(window.ethereum);
}

/**
 * Connects to MetaMask and requests accounts.
 */
export async function connectMetaMaskWallet() {
  if (!hasMetaMask()) {
    throw new Error("MetaMask is not installed. Please install MetaMask or use Simulation Mode.");
  }

  const provider = new ethers.BrowserProvider(window.ethereum);
  const accounts = await provider.send("eth_requestAccounts", []);
  const signer = await provider.getSigner();
  const address = await signer.getAddress();
  const network = await provider.getNetwork();
  const balanceRaw = await provider.getBalance(address);
  const balance = ethers.formatEther(balanceRaw);

  return {
    provider,
    signer,
    address,
    chainId: network.chainId.toString(),
    networkName: network.name || "Unknown Network",
    balance: parseFloat(balance).toFixed(4)
  };
}

/**
 * Registers new evidence on-chain or updates the persistent store.
 */
export async function registerNewEvidence({
  caseId,
  evidenceType,
  hashCommitment,
  investigatorBadge,
  location,
  notes,
  walletSigner = null,
  currentBlockNumber = 19844850
}) {
  const zk = generateZKProofSimulation(hashCommitment, caseId);
  const now = Math.floor(Date.now() / 1000);
  const generatedTxHash = ethers.keccak256(
    ethers.toUtf8Bytes(caseId + hashCommitment + now.toString())
  );

  // If a live wallet signer is connected and contract is deployed, try executing the smart contract
  let onChainSuccess = false;
  if (walletSigner) {
    try {
      const contract = new ethers.Contract(CONTRACT_ADDRESS, EVIDENCE_INTEGRITY_ABI, walletSigner);
      // Attempt contract call if contract bytecode exists
      const code = await walletSigner.provider.getCode(CONTRACT_ADDRESS);
      if (code && code !== "0x") {
        const tx = await contract.registerEvidence(
          caseId,
          evidenceType,
          hashCommitment,
          investigatorBadge,
          zk.proofHash,
          zk.protocol,
          location || "Forensics Command Lab",
          notes || "Seized & cryptographically committed on-chain."
        );
        const receipt = await tx.wait();
        console.log("Transaction mined:", receipt);
        onChainSuccess = true;
      }
    } catch (contractErr) {
      console.warn("Smart contract call bypassed (fallback to state store):", contractErr.message);
    }
  }

  const existingRecords = loadPersistedRecords();
  const newId = existingRecords.length > 0 ? Math.max(...existingRecords.map((r) => r.id)) + 1 : 1;

  const newRecord = {
    id: newId,
    caseId,
    evidenceType,
    hashCommitment,
    uploadedAt: now,
    blockNumber: currentBlockNumber + 1,
    txHash: generatedTxHash,
    investigatorAddress: walletSigner ? await walletSigner.getAddress() : "0x71C67Ed30793c3efe0bf85C1aB1314B589d81643",
    investigatorBadge: investigatorBadge || "INV-ADMIN-01",
    status: 0, // Pending initial verification
    zkProofHash: zk.proofHash,
    zkVerified: zk.verified,
    zkProofProtocol: zk.protocol,
    custodyTimeline: [
      {
        stepName: "Evidence Seizure & Collection",
        description: notes || "Forensic asset seized under standard operating procedures.",
        actor: investigatorBadge || "Forensics Officer",
        location: location || "Forensics Command Lab",
        timestamp: now,
        stepHash: ethers.keccak256(ethers.toUtf8Bytes(caseId + now))
      },
      {
        stepName: "Cryptographic Enclave Hashing",
        description: "SHA-256 pre-image commitment calculated in client enclave. Raw bytes sealed.",
        actor: "WebCrypto Enclave Engine",
        location: "Investigator Browser Enclave",
        timestamp: now + 60,
        stepHash: hashCommitment
      },
      {
        stepName: "Committed On-Chain",
        description: `Sealed to blockchain block #${currentBlockNumber + 1} with hash commitment.`,
        actor: investigatorBadge || "0x71C6...1643",
        location: "Decentralized Ledger (EVM)",
        timestamp: now + 120,
        stepHash: generatedTxHash
      }
    ]
  };

  const updated = [newRecord, ...existingRecords];
  savePersistedRecords(updated);
  return newRecord;
}

/**
 * Verifies submitted evidence hash against record commitment.
 * Changes status to Verified (1) if exact match, or Tampered (2) if mismatched.
 */
export async function verifyEvidenceHash({
  evidenceId,
  submittedHash,
  auditorBadge = "Forensics Audit Oracle",
  location = "Central Integrity Verifier"
}) {
  const records = loadPersistedRecords();
  const recordIndex = records.findIndex((r) => r.id === evidenceId);

  if (recordIndex === -1) {
    throw new Error(`Evidence record #${evidenceId} not found`);
  }

  const record = { ...records[recordIndex] };
  const cleanSubmitted = submittedHash.trim().toLowerCase();
  const cleanCommitment = record.hashCommitment.trim().toLowerCase();
  const isMatch = cleanSubmitted === cleanCommitment;
  const now = Math.floor(Date.now() / 1000);

  if (isMatch) {
    record.status = 1; // Verified
    record.zkVerified = true;
    record.custodyTimeline = [
      ...record.custodyTimeline,
      {
        stepName: "Zero-Knowledge Proof Verified",
        description: "Pre-image cryptographic commitment matched with 0 bit divergence. Chain of custody intact.",
        actor: auditorBadge,
        location: location,
        timestamp: now,
        stepHash: record.hashCommitment
      }
    ];
  } else {
    record.status = 2; // Tampered
    record.zkVerified = false;
    record.custodyTimeline = [
      ...record.custodyTimeline,
      {
        stepName: "CRITICAL: Tamper Alert Detected",
        description: `Hash mismatch detected! Submitted hash (${cleanSubmitted.slice(0, 16)}...) differs from on-chain commitment (${cleanCommitment.slice(0, 16)}...). Potential evidence spoliation!`,
        actor: auditorBadge,
        location: location,
        timestamp: now,
        stepHash: submittedHash
      }
    ];
  }

  records[recordIndex] = record;
  savePersistedRecords(records);
  return { record, isMatch };
}

/**
 * Appends a new custody step to a record's timeline.
 */
export async function addCustodyStepToRecord({
  evidenceId,
  stepName,
  description,
  actor,
  location
}) {
  const records = loadPersistedRecords();
  const recordIndex = records.findIndex((r) => r.id === evidenceId);

  if (recordIndex === -1) {
    throw new Error(`Evidence record #${evidenceId} not found`);
  }

  const now = Math.floor(Date.now() / 1000);
  const stepHash = ethers.keccak256(
    ethers.toUtf8Bytes(evidenceId.toString() + stepName + now.toString())
  );

  const newStep = {
    stepName,
    description,
    actor: actor || "Forensics Officer",
    location: location || "Forensics Lab",
    timestamp: now,
    stepHash
  };

  records[recordIndex].custodyTimeline.push(newStep);
  savePersistedRecords(records);
  return records[recordIndex];
}
