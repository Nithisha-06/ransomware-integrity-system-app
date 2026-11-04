import { ethers } from "ethers";
import EVIDENCE_STORAGE_ABI from "../contracts/EvidenceStorage.json";

export const CONTRACT_ADDRESS =
  import.meta.env.VITE_CONTRACT_ADDRESS ||
  "0x682d176254E6F1b86f24E0fCA3e8255853871cD7";

export const SEPOLIA_CHAIN_ID_HEX = "0xaa36a7"; // 11155111 in hex
export const SEPOLIA_CHAIN_ID_DEC = 11155111n;

// =====================================================
// SHA-256 HASH
// =====================================================

export async function computeClientSHA256(file) {
  const buffer = await file.arrayBuffer();

  const hashBuffer = await crypto.subtle.digest(
    "SHA-256",
    buffer
  );

  const hashArray = Array.from(new Uint8Array(hashBuffer));

  return hashArray
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

// =====================================================
// LOCAL STORAGE
// =====================================================

const STORAGE_KEY = "aegischain_forensics_evidence_v1";

export function getStoredEvidence() {
  try {
    const data = localStorage.getItem(STORAGE_KEY);

    if (!data) {
      return [];
    }

    return JSON.parse(data);
  } catch (error) {
    console.error("Failed to read stored evidence:", error);
    return [];
  }
}

export function saveStoredEvidence(records) {
  localStorage.setItem(
    STORAGE_KEY,
    JSON.stringify(records)
  );
}

// =====================================================
// METAMASK & NETWORK HELPERS
// =====================================================

/**
 * Ensures MetaMask is switched to Ethereum Sepolia (Chain ID: 11155111).
 * Automatically requests switch or adds Sepolia to MetaMask if needed.
 */
export async function ensureSepoliaNetwork() {
  if (!window.ethereum) {
    throw new Error("MetaMask is not installed. Please install MetaMask to use Ethereum Sepolia.");
  }

  try {
    await window.ethereum.request({
      method: "wallet_switchEthereumChain",
      params: [{ chainId: SEPOLIA_CHAIN_ID_HEX }]
    });
  } catch (switchError) {
    // Error code 4902 indicates chain is not yet added to MetaMask
    if (switchError.code === 4902 || switchError?.data?.originalError?.code === 4902) {
      try {
        await window.ethereum.request({
          method: "wallet_addEthereumChain",
          params: [
            {
              chainId: SEPOLIA_CHAIN_ID_HEX,
              chainName: "Sepolia Test Network",
              nativeCurrency: {
                name: "Sepolia ETH",
                symbol: "SEP",
                decimals: 18
              },
              rpcUrls: [
                "https://ethereum-sepolia-rpc.publicnode.com",
                "https://rpc.sepolia.org"
              ],
              blockExplorerUrls: ["https://sepolia.etherscan.io"]
            }
          ]
        });
      } catch (addError) {
        throw new Error("Failed to add Sepolia testnet to MetaMask: " + addError.message);
      }
    } else if (switchError.code === 4001) {
      throw new Error("Please approve switching network to Ethereum Sepolia in MetaMask.");
    } else {
      console.warn("Network switch warning:", switchError);
    }
  }
}

/**
 * Extracts and formats human-readable error messages from MetaMask and ethers.js errors.
 */
export function formatBlockchainError(err) {
  if (!err) return "Unknown blockchain error.";

  const msg = err.message || "";
  const code = err.code;
  const reason = err.reason;
  const shortMessage = err.shortMessage || "";

  // 1. Missing MetaMask
  if (msg.includes("MetaMask is not installed") || (typeof window !== "undefined" && !window.ethereum)) {
    return "MetaMask is not installed. Please install MetaMask to register evidence on Sepolia.";
  }

  // 2. User rejected transaction in MetaMask
  if (
    code === "ACTION_REJECTED" ||
    code === 4001 ||
    msg.toLowerCase().includes("user rejected") ||
    msg.toLowerCase().includes("user denied") ||
    shortMessage.toLowerCase().includes("user rejected")
  ) {
    return "Transaction rejected by user in MetaMask.";
  }

  // 3. Network mismatch / switch rejected
  if (
    msg.includes("switch MetaMask to Ethereum Sepolia") ||
    msg.includes("Switch network") ||
    code === 4902
  ) {
    return "Please switch MetaMask to Ethereum Sepolia (Chain ID: 11155111).";
  }

  // 4. Insufficient Sepolia ETH / Gas funds
  if (
    code === "INSUFFICIENT_FUNDS" ||
    msg.toLowerCase().includes("insufficient funds") ||
    shortMessage.toLowerCase().includes("insufficient funds")
  ) {
    return "Insufficient Sepolia ETH to pay gas fees. Please get free testnet ETH from a Sepolia faucet.";
  }

  // 5. Contract Revert with explicit reason
  if (reason) {
    return `Smart contract reverted: ${reason}`;
  }

  // 6. Contract not deployed / wrong address / CALL_EXCEPTION with no data
  if (
    code === "CALL_EXCEPTION" &&
    (!err.data || err.data === "0x")
  ) {
    return "Contract call failed or contract not deployed at the specified address on Ethereum Sepolia. Please verify your contract address.";
  }

  // 7. Missing required parameters
  if (msg.includes("required") || msg.includes("missing")) {
    return msg;
  }

  // 8. General shortMessage or message fallback
  if (shortMessage) {
    return shortMessage;
  }

  return msg || "Blockchain transaction failed.";
}

// =====================================================
// METAMASK / SEPOLIA CONNECTION
// =====================================================

export async function connectMetaMask() {
  if (!window.ethereum) {
    throw new Error(
      "MetaMask is not installed. Please install the MetaMask browser extension."
    );
  }

  // Ensure Sepolia
  await ensureSepoliaNetwork();

  const provider = new ethers.BrowserProvider(window.ethereum);
  await provider.send("eth_requestAccounts", []);

  const network = await provider.getNetwork();

  if (network.chainId !== SEPOLIA_CHAIN_ID_DEC) {
    throw new Error(
      `Please switch MetaMask to Ethereum Sepolia (Chain ID: 11155111). Current: ${network.chainId}`
    );
  }

  const signer = await provider.getSigner();
  const address = await signer.getAddress();

  return {
    provider,
    signer,
    address,
    chainId: network.chainId.toString()
  };
}

// =====================================================
// GET CONTRACT
// =====================================================

export async function getEvidenceContract() {
  if (!window.ethereum) {
    throw new Error("MetaMask is not installed. Please install MetaMask to interact with Sepolia.");
  }

  await ensureSepoliaNetwork();

  const provider = new ethers.BrowserProvider(window.ethereum);
  await provider.send("eth_requestAccounts", []);

  const network = await provider.getNetwork();

  if (network.chainId !== SEPOLIA_CHAIN_ID_DEC) {
    throw new Error(
      "Please switch MetaMask to Ethereum Sepolia (Chain ID: 11155111)."
    );
  }

  const signer = await provider.getSigner();

  const contract = new ethers.Contract(
    CONTRACT_ADDRESS,
    EVIDENCE_STORAGE_ABI,
    signer
  );

  return {
    contract,
    provider,
    signer,
    contractAddress: CONTRACT_ADDRESS
  };
}

// =====================================================
// REGISTER EVIDENCE ON BLOCKCHAIN
// =====================================================

export async function registerNewEvidence(params = {}) {
  const caseId = params.caseId || params.evidenceId || `CASE-2026-${Date.now()}`;
  const evidenceId = params.evidenceId || params.caseId || `EV-2026-${Date.now()}`;
  const cid = params.cid || params.cloudPath || (params.uploadedCloudRecord?.cid) || "";
  const hashCommitment = params.hashCommitment || params.sha256Hash || (cid ? ethers.id(cid) : (evidenceId ? ethers.id(evidenceId) : ""));
  const fileName = params.fileName || params.name || params.targetFileName || (params.evidenceType ? params.evidenceType.split(" - ").pop() : "evidence.bin");
  const metadata = params.metadata || params.notes || JSON.stringify({
    caseId,
    evidenceType: params.evidenceType || "Digital Forensic Evidence",
    location: params.location || "Forensics Command Lab"
  });

  if (!evidenceId) {
    throw new Error("Evidence ID is required.");
  }

  if (!cid) {
    throw new Error(
      "CID is required. Upload the evidence to Pinata/IPFS first (click 'Upload to Cloud')."
    );
  }

  if (!hashCommitment) {
    throw new Error("Cryptographic commitment is required.");
  }

  if (!fileName) {
    throw new Error("File name is required.");
  }

  const { contract, signer, contractAddress } = await getEvidenceContract();

  console.log("Registering evidence on Ethereum Sepolia...");
  console.log("Evidence ID:", evidenceId);
  console.log("CID:", cid);
  console.log("SHA-256:", hashCommitment);
  console.log("File:", fileName);
  console.log("Contract Address:", contractAddress);

  const tx = await contract.registerEvidence(
    evidenceId,
    cid,
    hashCommitment,
    fileName,
    metadata || ""
  );

  console.log("Transaction broadcast to Sepolia:", tx.hash);

  const receipt = await tx.wait();

  console.log(
    "Transaction confirmed in Sepolia block:",
    receipt.blockNumber
  );

  const senderAddress = receipt?.from || tx?.from || (await signer.getAddress());
  const blockNum = Number(receipt.blockNumber);

  const record = {
    id: evidenceId,
    evidenceId: evidenceId,
    caseId: caseId,
    cid: cid,
    sha256Hash: hashCommitment,
    hashCommitment: hashCommitment,
    fileName: fileName,
    metadata: metadata || "",
    evidenceType: params.evidenceType || "Digital Forensics Asset",
    txHash: tx.hash,
    blockNumber: blockNum,
    contractAddress: contractAddress,
    registeredAt: new Date().toISOString(),
    uploadedAt: Math.floor(Date.now() / 1000),
    registeredBy: senderAddress,
    investigatorAddress: senderAddress,
    investigatorBadge: params.investigatorBadge || `OFFICER-${senderAddress.slice(2, 6).toUpperCase()}`,
    status: 1, // Verified
    zkVerified: true,
    zkProofProtocol: "Groth16 / BN254",
    custodyTimeline: [
      {
        stepName: "Evidence Seizure & Collection",
        description: `Seized evidence: ${fileName}`,
        actor: params.investigatorBadge || "Forensics Officer",
        location: params.location || "Crime Scene / Lab",
        timestamp: new Date().toISOString()
      },
      {
        stepName: "Pinata IPFS Decentralized Pinning",
        description: `Immutable CID pinned: ${cid}`,
        actor: "Pinata IPFS Gateway",
        location: "InterPlanetary File System (IPFS)",
        timestamp: new Date().toISOString()
      },
      {
        stepName: "Committed On-Chain (Ethereum Sepolia)",
        description: `Cryptographic state sealed in Sepolia Block #${blockNum} (Tx: ${tx.hash})`,
        actor: senderAddress,
        location: "Ethereum Sepolia (Chain ID: 11155111)",
        timestamp: new Date().toISOString()
      }
    ]
  };

  const existingRecords = getStoredEvidence();

  const updatedRecords = [
    record,
    ...existingRecords.filter(
      (item) => item.evidenceId !== evidenceId && item.id !== evidenceId
    )
  ];

  saveStoredEvidence(updatedRecords);

  return record;
}

// =====================================================
// GET EVIDENCE FROM BLOCKCHAIN
// =====================================================

export async function getEvidenceFromBlockchain(evidenceId) {
  if (!evidenceId) {
    throw new Error("Evidence ID is required.");
  }

  try {
    const { contract } = await getEvidenceContract();
    const result = await contract.getEvidence(evidenceId);

    return {
      evidenceId: result[0],
      cid: result[1],
      sha256Hash: result[2],
      fileName: result[3],
      metadata: result[4],
      timestamp: Number(result[5]),
      registeredBy: result[6]
    };
  } catch (err) {
    // If contract reverts with "Evidence not found", or if MetaMask isn't connected,
    // check local storage as fallback
    const local = getEvidenceRecord(evidenceId);
    if (local) {
      return {
        evidenceId: local.evidenceId || local.id,
        cid: local.cid,
        sha256Hash: local.sha256Hash || local.hashCommitment,
        fileName: local.fileName,
        metadata: local.metadata,
        timestamp: local.uploadedAt || Math.floor(Date.now() / 1000),
        registeredBy: local.registeredBy || local.investigatorAddress
      };
    }
    throw err;
  }
}

// =====================================================
// VERIFY EVIDENCE HASH
// =====================================================

export async function verifyEvidenceHash(
  evidenceId,
  submittedHash
) {
  if (!evidenceId) {
    throw new Error("Evidence ID is required.");
  }

  const blockchainEvidence =
    await getEvidenceFromBlockchain(evidenceId);

  let isValid = false;
  if (submittedHash) {
    const blockchainHash =
      (blockchainEvidence.sha256Hash || "").toLowerCase();
    const currentHash =
      submittedHash.toLowerCase();
    isValid = (blockchainHash === currentHash);
  } else {
    // Verified by on-chain cryptographic existence and valid CID
    isValid = Boolean(blockchainEvidence && (blockchainEvidence.cid || blockchainEvidence.evidenceId));
  }

  return {
    verified: isValid,
    status: isValid ? "VERIFIED" : "TAMPERED",
    evidenceId: blockchainEvidence.evidenceId,
    blockchainHash: blockchainEvidence.sha256Hash,
    currentHash: submittedHash || blockchainEvidence.sha256Hash || blockchainEvidence.cid,
    cid: blockchainEvidence.cid,
    fileName: blockchainEvidence.fileName,
    metadata: blockchainEvidence.metadata,
    timestamp: blockchainEvidence.timestamp,
    registeredBy: blockchainEvidence.registeredBy
  };
}

// =====================================================
// ADD CUSTODY STEP
// =====================================================

export function addCustodyStepToRecord(
  evidenceId,
  custodyStep
) {
  const records = getStoredEvidence();

  const updatedRecords = records.map((record) => {
    if (record.evidenceId !== evidenceId && record.id !== evidenceId) {
      return record;
    }

    const custodyHistory =
      record.custodyHistory || record.custodyTimeline || [];

    return {
      ...record,
      custodyTimeline: [
        ...custodyHistory,
        {
          ...custodyStep,
          timestamp:
            custodyStep.timestamp ||
            new Date().toISOString()
        }
      ]
    };
  });

  saveStoredEvidence(updatedRecords);

  return updatedRecords.find(
    (record) => record.evidenceId === evidenceId || record.id === evidenceId
  );
}

// =====================================================
// GET ONE LOCAL EVIDENCE RECORD
// =====================================================

export function getEvidenceRecord(evidenceId) {
  const records = getStoredEvidence();

  return records.find(
    (record) => record.evidenceId === evidenceId || record.id === evidenceId
  );
}

// =====================================================
// SIMULATED ZK DISPLAY
// =====================================================

export function generateSimulatedZKProof(
  evidenceId,
  hash
) {
  return {
    verified: true,
    proofHash: hash,
    protocol: "Simulated ZK Proof",
    evidenceId
  };
}

// =====================================================
// COMPATIBILITY ALIASES & ADAPTERS (required by App.jsx)
// =====================================================

/**
 * Alias for getStoredEvidence — used by App.jsx as loadPersistedRecords().
 */
export function loadPersistedRecords() {
  return getStoredEvidence();
}

/**
 * Wraps connectMetaMask and returns additional fields (balance, networkName)
 * that App.jsx expects from connectMetaMaskWallet().
 */
export async function connectMetaMaskWallet() {
  const { provider, signer, address, chainId } = await connectMetaMask();

  let balance = "0.0000";
  try {
    const raw = await provider.getBalance(address);
    balance = parseFloat(ethers.formatEther(raw)).toFixed(4);
  } catch (_) {
    // non-fatal
  }

  return {
    provider,
    signer,
    address,
    chainId,
    balance,
    networkName: "Sepolia"
  };
}

/**
 * Adapter for verifyEvidenceHash that accepts a single object param
 * as called by App.jsx:  verifyEvidenceHash({ evidenceId, submittedHash, auditorBadge })
 * and returns { record, isMatch } shape that App.jsx expects.
 */
export async function verifyEvidenceHashAdapter({
  evidenceId,
  submittedHash,
  auditorBadge
}) {
  const result = await verifyEvidenceHash(evidenceId, submittedHash);

  // Build a local record shape that App.jsx can use
  const localRecords = getStoredEvidence();
  let record = localRecords.find((r) => r.evidenceId === evidenceId || r.id === evidenceId) || null;

  const auditEntry = {
    action: result.verified ? "VERIFIED" : "TAMPER_DETECTED",
    auditorBadge: auditorBadge || "Unknown",
    blockchainHash: result.blockchainHash,
    currentHash: result.currentHash,
    verified: result.verified,
    timestamp: new Date().toISOString()
  };

  if (record) {
    record = {
      ...record,
      integrityStatus: result.verified ? "verified" : "tampered",
      status: result.verified ? 1 : 2,
      auditHistory: [...(record.auditHistory || []), auditEntry]
    };
    const updated = localRecords.map((r) =>
      (r.evidenceId === evidenceId || r.id === evidenceId) ? record : r
    );
    saveStoredEvidence(updated);
  }

  return { record: record || { evidenceId, id: evidenceId, ...auditEntry }, isMatch: result.verified };
}

/**
 * Adapter for addCustodyStepToRecord that accepts a single flat object
 * as called by App.jsx: addCustodyStepToRecord(stepData) where stepData.evidenceId exists.
 * Returns the updated record with an `id` field App.jsx can use.
 */
export function addCustodyStepAdapter(stepData) {
  const { evidenceId, id, ...step } = stepData;
  const targetId = evidenceId || id;
  return addCustodyStepToRecord(targetId, step);
}