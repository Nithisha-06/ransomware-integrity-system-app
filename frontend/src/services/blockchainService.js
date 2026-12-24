import { ethers } from "ethers";
import EVIDENCE_STORAGE_ABI from "../contracts/EvidenceStorage.json";

export const CONTRACT_ADDRESS =
  (import.meta.env.VITE_CONTRACT_ADDRESS || "").trim() ||
  "0x682d176254E6F1b86f24E0fCA3e8255853871cD7";
export const EXPECTED_WALLET_ADDRESS = "0xFd79f981572cB36023639d0A148db4BE6CfB665C";

export const SEPOLIA_CHAIN_ID_HEX = "0xaa36a7"; // 11155111 in hex
export const SEPOLIA_CHAIN_ID_DEC = 11155111n;
export const SEPOLIA_NETWORK_NAME = "Ethereum Sepolia";
export const SEPOLIA_EXPLORER_URL = "https://sepolia.etherscan.io";

const SEPOLIA_RPC_URLS = [
  "https://ethereum-sepolia-rpc.publicnode.com",
  "https://sepolia.drpc.org",
  "https://rpc.sepolia.org"
];

// =====================================================
// PROVIDER & NETWORK HELPERS
// =====================================================

/**
 * Returns the MetaMask EIP-1193 provider if installed.
 * Handles browsers with multiple injected wallet extensions.
 */
export function getMetaMaskProvider() {
  if (typeof window === "undefined" || !window.ethereum) {
    return null;
  }

  const injected = window.ethereum;
  if (Array.isArray(injected.providers) && injected.providers.length > 0) {
    const mm = injected.providers.find((provider) => provider?.isMetaMask === true);
    if (mm && typeof mm.request === "function") return mm;
  }

  // Some browsers expose MetaMask directly; others expose a provider multiplexer.
  // Do not silently connect to a different wallet when MetaMask is not identifiable.
  return injected.isMetaMask === true && typeof injected.request === "function"
    ? injected
    : null;
}

/**
 * Returns a read-only ethers.js JsonRpcProvider connected to Ethereum Sepolia.
 * Used strictly for read-only verification / contract availability checks.
 */
export function getSepoliaReadProvider() {
  const rpcUrl = (import.meta.env.VITE_SEPOLIA_RPC_URL || "").trim() || SEPOLIA_RPC_URLS[0];
  return new ethers.JsonRpcProvider(rpcUrl, 11155111, { staticNetwork: true });
}

/**
 * Human-readable network label for common EVM chain IDs.
 */
export function getNetworkDisplayName(chainId) {
  const id = BigInt(chainId || 0);
  if (id === SEPOLIA_CHAIN_ID_DEC) return "Ethereum Sepolia";
  if (id === 1n) return "Ethereum Mainnet";
  if (id === 137n) return "Polygon Mainnet";
  if (id === 80002n) return "Polygon Amoy";
  if (id === 42161n) return "Arbitrum One";
  if (id === 10n) return "Optimism";
  if (id === 56n) return "BNB Smart Chain";
  return `Unsupported Network (Chain ID: ${id.toString()})`;
}

/**
 * Normalizes a SHA-256 hex digest for reliable case-insensitive comparison.
 */
export function normalizeSha256(hash) {
  if (!hash || typeof hash !== "string") return "";
  return hash.trim().toLowerCase().replace(/^0x/, "");
}

/**
 * Rejects missing or local/fake CID placeholders before on-chain registration.
 */
export function isValidIpfsCid(cid) {
  if (!cid || typeof cid !== "string") return false;
  const trimmed = cid.trim();
  if (!trimmed || trimmed === "Not available" || trimmed === "—") return false;
  return /^b[a-z2-7]{20,}$/i.test(trimmed) || /^Qm[1-9A-HJ-NP-Za-km-z]{44}$/.test(trimmed);
}

export function isExpectedWalletAddress(address) {
  return Boolean(address && ethers.isAddress(address) && address.toLowerCase() === EXPECTED_WALLET_ADDRESS.toLowerCase());
}

/**
 * Checks whether CONTRACT_ADDRESS is valid and deployed on the given provider's network.
 */
export async function checkContractAccessible(providerOverride = null) {
  if (!ethers.isAddress(CONTRACT_ADDRESS)) {
    return {
      accessible: false,
      reason: `Invalid smart contract address configured: ${CONTRACT_ADDRESS}`
    };
  }

  try {
    const provider = providerOverride || getSepoliaReadProvider();
    const network = await provider.getNetwork();
    if (network.chainId !== SEPOLIA_CHAIN_ID_DEC) {
      return {
        accessible: false,
        reason: `Wrong network (${getNetworkDisplayName(network.chainId)}). Switch to Ethereum Sepolia (Chain ID: 11155111).`
      };
    }

    const code = await provider.getCode(CONTRACT_ADDRESS);
    if (!code || code === "0x") {
      return {
        accessible: false,
        reason: `No smart contract deployed at ${CONTRACT_ADDRESS} on Ethereum Sepolia.`
      };
    }

    return {
      accessible: true,
      codeSize: Math.floor((code.length - 2) / 2),
      contractAddress: CONTRACT_ADDRESS
    };
  } catch (err) {
    return {
      accessible: false,
      reason: `Unable to reach Ethereum Sepolia RPC: ${err.shortMessage || err.message}`
    };
  }
}

// =====================================================
// SHA-256 HASH
// =====================================================

export async function computeClientSHA256(file) {
  const buffer = await file.arrayBuffer();
  const hashBuffer = await crypto.subtle.digest("SHA-256", buffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

// =====================================================
// LOCAL STORAGE (CACHE ONLY — NEVER TREATED AS WALLET CONNECTION)
// =====================================================

const STORAGE_KEY = "aegischain_forensics_evidence_v1";

export function getStoredEvidence() {
  try {
    const data = localStorage.getItem(STORAGE_KEY);
    if (!data) return [];
    const parsed = JSON.parse(data);
    return Array.isArray(parsed) ? parsed : [];
  } catch (error) {
    console.error("Failed to read stored evidence:", error);
    return [];
  }
}

export function saveStoredEvidence(records) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(records));
}

// =====================================================
// METAMASK & SEPOLIA SWITCHING
// =====================================================

/**
 * Switches MetaMask to Ethereum Sepolia (Chain ID: 11155111).
 * Adds Sepolia automatically if MetaMask returns error 4902.
 */
export async function ensureSepoliaNetwork() {
  const ethereum = getMetaMaskProvider();
  if (!ethereum) {
    throw new Error("MetaMask is not installed. Please install the MetaMask browser extension.");
  }

  try {
    await ethereum.request({
      method: "wallet_switchEthereumChain",
      params: [{ chainId: SEPOLIA_CHAIN_ID_HEX }]
    });
  } catch (switchError) {
    const errCode = switchError?.code ?? switchError?.data?.originalError?.code;
    if (errCode === 4902) {
      try {
        await ethereum.request({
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
              rpcUrls: SEPOLIA_RPC_URLS,
              blockExplorerUrls: [SEPOLIA_EXPLORER_URL]
            }
          ]
        });
      } catch (addError) {
        if (addError?.code === 4001) {
          throw new Error("Adding Ethereum Sepolia was rejected in MetaMask.");
        }
        throw new Error("Failed to add Sepolia testnet to MetaMask: " + (addError?.message || addError));
      }
    } else if (errCode === 4001) {
      throw new Error("Please approve switching network to Ethereum Sepolia (Chain ID: 11155111) in MetaMask.");
    } else if (errCode === -32002) {
      throw new Error("A MetaMask network switch request is already pending. Open MetaMask to approve it.");
    } else {
      throw new Error(
        `Failed to switch MetaMask to Ethereum Sepolia: ${switchError?.message || "Unknown network error"}`
      );
    }
  }
}

export async function switchToSepoliaNetwork() {
  return ensureSepoliaNetwork();
}

/**
 * Extracts and formats human-readable error messages from MetaMask and ethers.js errors.
 */
export function formatBlockchainError(err) {
  if (!err) return "Unknown blockchain error.";

  const msg = err.message || "";
  const lowerMsg = msg.toLowerCase();
  const code = err.code ?? err?.info?.error?.code;
  const reason = err.reason;
  const shortMessage = err.shortMessage || "";

  if (lowerMsg.includes("metamask is not installed")) {
    return "MetaMask is not installed in this browser profile. Install and enable the MetaMask extension, then refresh the page.";
  }

  if (code === 4100 || lowerMsg.includes("unauthorized")) {
    return "MetaMask has not authorized this site. Unlock MetaMask, connect the selected account, and approve the account access request.";
  }

  if (code === 4900 || code === 4901 || lowerMsg.includes("provider is disconnected")) {
    return "MetaMask is disconnected from the site or the selected network. Reconnect the wallet and try again.";
  }

  if (lowerMsg.includes("couldn't connect to metamask") || lowerMsg.includes("could not connect to metamask")) {
    return "The browser could not reach MetaMask. Unlock the extension, make sure this site is allowed to connect, then refresh and retry.";
  }

  if (code === -32002 || lowerMsg.includes("already pending")) {
    return "A MetaMask request is already open/pending. Please unlock MetaMask and approve or dismiss the prompt.";
  }

  if (
    code === "ACTION_REJECTED" ||
    code === 4001 ||
    lowerMsg.includes("user rejected") ||
    lowerMsg.includes("user denied") ||
    shortMessage.toLowerCase().includes("user rejected")
  ) {
    return "Request rejected by user in MetaMask.";
  }

  if (lowerMsg.includes("locked") || lowerMsg.includes("no accounts")) {
    return "MetaMask appears to be locked or has no account selected. Unlock MetaMask and try again.";
  }

  if (
    lowerMsg.includes("switch metamask to ethereum sepolia") ||
    lowerMsg.includes("wrong network") ||
    lowerMsg.includes("unsupported network") ||
    code === 4902
  ) {
    return "Wrong network. Please switch MetaMask to Ethereum Sepolia Testnet (Chain ID: 11155111).";
  }

  if (
    code === "INSUFFICIENT_FUNDS" ||
    lowerMsg.includes("insufficient funds") ||
    shortMessage.toLowerCase().includes("insufficient funds")
  ) {
    return "Insufficient Sepolia ETH to pay gas fees. Request free testnet ETH from a Sepolia faucet for your wallet.";
  }

  if (lowerMsg.includes("invalid smart contract address") || lowerMsg.includes("no smart contract deployed")) {
    return msg;
  }

  if (lowerMsg.includes("evidence not found")) {
    return "Evidence ID does not exist on Ethereum Sepolia smart contract.";
  }

  if (lowerMsg.includes("missing") || lowerMsg.includes("required") || lowerMsg.includes("ipfs cid")) {
    return msg;
  }

  if (reason) {
    return `Smart contract reverted: ${reason}`;
  }

  if (code === "CALL_EXCEPTION" && (!err.data || err.data === "0x")) {
    return "Contract call failed on Ethereum Sepolia. Verify the contract address and ABI match the deployed EvidenceStorage contract.";
  }

  if (
    code === "NETWORK_ERROR" ||
    code === "TIMEOUT" ||
    lowerMsg.includes("failed to fetch") ||
    lowerMsg.includes("could not detect network")
  ) {
    return "RPC connection failure while contacting Ethereum Sepolia. Check your internet connection or MetaMask RPC settings.";
  }

  if (shortMessage) {
    return shortMessage;
  }

  return msg || "Blockchain transaction failed.";
}

// =====================================================
// METAMASK CONNECTION (REAL BROWSER PROVIDER ONLY)
// =====================================================

/**
 * Connects directly to MetaMask via EIP-1193 browser provider.
 * Never treats localStorage as a connected wallet.
 * If the wallet is on a wrong network, returns isSepolia: false with switch warning
 * unless requireSepolia is true.
 */
export async function connectMetaMask({ requireSepolia = false, autoSwitch = true } = {}) {
  const ethereum = getMetaMaskProvider();
  if (!ethereum) {
    throw new Error(
      "MetaMask was not detected. Install or enable the MetaMask extension in this browser, then refresh the application."
    );
  }

  // Request account access first so locked MetaMask / rejection surfaces clearly
  let accounts;
  try {
    accounts = await ethereum.request({ method: "eth_requestAccounts" });
  } catch (reqErr) {
    throw new Error(formatBlockchainError(reqErr));
  }

  if (!accounts || accounts.length === 0) {
    throw new Error("MetaMask appears to be locked or no accounts were authorized.");
  }

  // Attempt switching to Sepolia automatically if requested
  let preNetwork;
  try {
    const preProvider = new ethers.BrowserProvider(ethereum);
    preNetwork = await preProvider.getNetwork();
  } catch (providerErr) {
    throw new Error(
      `Could not read the network from MetaMask. Unlock MetaMask and check its connection, then retry. ${formatBlockchainError(providerErr)}`
    );
  }

  if (autoSwitch && preNetwork.chainId !== SEPOLIA_CHAIN_ID_DEC) {
    try {
      await ensureSepoliaNetwork();
    } catch (switchErr) {
      if (requireSepolia) throw switchErr;
      // The UI can still show the connected account and offer its existing switch action.
    }
  }

  let provider;
  let network;
  let signer;
  let address;
  try {
    // Recreate BrowserProvider after a chain switch so ethers reads the updated chain.
    provider = new ethers.BrowserProvider(ethereum);
    network = await provider.getNetwork();
    if (requireSepolia && network.chainId !== SEPOLIA_CHAIN_ID_DEC) {
      throw new Error(
        `Wrong network: currently on ${getNetworkDisplayName(network.chainId)}. Please switch MetaMask to Ethereum Sepolia (Chain ID: 11155111).`
      );
    }
    signer = await provider.getSigner(accounts[0]);
    address = await signer.getAddress();
  } catch (providerErr) {
    throw new Error(formatBlockchainError(providerErr));
  }

  const isSepolia = network.chainId === SEPOLIA_CHAIN_ID_DEC;

  let balance = "0.0000";
  try {
    const raw = await provider.getBalance(address);
    balance = parseFloat(ethers.formatEther(raw)).toFixed(4);
  } catch (_) {
    // Non-fatal balance display failure
  }

  const contractCheck = isSepolia
    ? await checkContractAccessible(provider)
    : {
        accessible: false,
        reason: `Switch to Ethereum Sepolia (Chain ID: 11155111) to access contract ${CONTRACT_ADDRESS}.`
      };

  return {
    provider,
    signer,
    address,
    isExpectedWallet: isExpectedWalletAddress(address),
    chainId: network.chainId.toString(),
    networkName: getNetworkDisplayName(network.chainId),
    isSepolia,
    balance,
    contractAddress: CONTRACT_ADDRESS,
    contractAccessible: contractCheck.accessible,
    contractStatus: contractCheck.accessible
      ? `Accessible on Sepolia (${contractCheck.codeSize} bytes)`
      : contractCheck.reason
  };
}

/**
 * Inspects current MetaMask state WITHOUT prompting the user (used on account/chain changes).
 */
export async function refreshConnectedWalletState() {
  const ethereum = getMetaMaskProvider();
  if (!ethereum) return null;

  const accounts = await ethereum.request({ method: "eth_accounts" });
  if (!accounts || accounts.length === 0) {
    return null;
  }

  const provider = new ethers.BrowserProvider(ethereum);
  const network = await provider.getNetwork();
  const isSepolia = network.chainId === SEPOLIA_CHAIN_ID_DEC;
  const signer = await provider.getSigner(accounts[0]);
  const address = await signer.getAddress();

  let balance = "0.0000";
  try {
    const raw = await provider.getBalance(address);
    balance = parseFloat(ethers.formatEther(raw)).toFixed(4);
  } catch (_) {}

  const contractCheck = isSepolia
    ? await checkContractAccessible(provider)
    : {
        accessible: false,
        reason: `Switch to Ethereum Sepolia (Chain ID: 11155111) to access contract ${CONTRACT_ADDRESS}.`
      };

  return {
    provider,
    signer,
    address,
    isExpectedWallet: isExpectedWalletAddress(address),
    chainId: network.chainId.toString(),
    networkName: getNetworkDisplayName(network.chainId),
    isSepolia,
    balance,
    contractAddress: CONTRACT_ADDRESS,
    contractAccessible: contractCheck.accessible,
    contractStatus: contractCheck.accessible
      ? `Accessible on Sepolia (${contractCheck.codeSize} bytes)`
      : contractCheck.reason
  };
}

// =====================================================
// GET CONTRACT (SIGNER ON SEPOLIA ONLY)
// =====================================================

export async function getEvidenceContract() {
  const { provider, signer, address, contractAccessible, contractStatus } =
    await connectMetaMask({ requireSepolia: true, autoSwitch: true });

  if (!isExpectedWalletAddress(address)) {
    throw new Error(`Connected wallet ${address} does not match the authorized account ${EXPECTED_WALLET_ADDRESS}. Select the authorized account in MetaMask before registering evidence.`);
  }

  if (!contractAccessible) {
    throw new Error(contractStatus || `Smart contract not accessible at ${CONTRACT_ADDRESS} on Ethereum Sepolia.`);
  }

  const contract = new ethers.Contract(
    CONTRACT_ADDRESS,
    EVIDENCE_STORAGE_ABI,
    signer
  );

  return {
    contract,
    provider,
    signer,
    address,
    contractAddress: CONTRACT_ADDRESS
  };
}

// =====================================================
// REGISTER EVIDENCE ON ETHEREUM SEPOLIA
// =====================================================

export async function registerNewEvidence(params = {}) {
  const evidenceId = (params.evidenceId || params.caseId || "").trim();
  const caseId = (params.caseId || evidenceId).trim();
  const cid = (params.cid || params.cloudPath || params.uploadedCloudRecord?.cid || "").trim();
  const sha256Hash = normalizeSha256(params.sha256Hash || params.hashCommitment || "");
  const fileName = (params.fileName || params.name || params.targetFileName || "").trim();
  const metadata =
    params.metadata ||
    JSON.stringify({
      caseId,
      evidenceType: params.evidenceType || "Digital Forensic Evidence",
      location: params.location || "Forensics Command Lab"
    });

  if (!evidenceId) {
    throw new Error("Evidence ID is required for blockchain registration.");
  }

  if (!isValidIpfsCid(cid)) {
    throw new Error(
      "Missing real IPFS CID. Configure PINATA_JWT in .env and click 'Upload to Cloud' (local storage is not IPFS storage)."
    );
  }

  if (!sha256Hash || !/^[a-f0-9]{64}$/.test(sha256Hash)) {
    throw new Error(
      "A valid 64-character SHA-256 hash of the evidence file is required. Select and scan the file first."
    );
  }

  if (!fileName) {
    throw new Error("File name is required.");
  }

  const { contract, signer, provider, contractAddress } = await getEvidenceContract();

  // Optional sanity check for gas funds before prompting transaction
  const senderAddress = await signer.getAddress();
  try {
    const bal = await provider.getBalance(senderAddress);
    if (bal === 0n) {
      throw new Error(
        `Insufficient Sepolia ETH (0.0 SEP ETH) in wallet ${senderAddress}. Request free testnet ETH from a Sepolia faucet before registering on-chain.`
      );
    }
  } catch (balErr) {
    if (balErr.message?.includes("Insufficient Sepolia ETH")) {
      throw balErr;
    }
  }

  const tx = await contract.registerEvidence(
    evidenceId,
    cid,
    sha256Hash,
    fileName,
    metadata || ""
  );

  const receipt = await tx.wait();
  if (!receipt || receipt.status !== 1) {
    throw new Error("Transaction reverted on Ethereum Sepolia.");
  }

  let onChainTimestamp = Math.floor(Date.now() / 1000);
  try {
    const block = await provider.getBlock(receipt.blockNumber);
    if (block?.timestamp) {
      onChainTimestamp = Number(block.timestamp);
    }
  } catch (_) {}

  const blockNum = Number(receipt.blockNumber);
  const confirmedFrom = receipt.from || tx.from || senderAddress;

  const record = {
    id: evidenceId,
    evidenceId,
    caseId,
    cid,
    sha256Hash,
    hashCommitment: sha256Hash,
    fileName,
    metadata: metadata || "",
    evidenceType: params.evidenceType || "Digital Forensics Asset",
    txHash: receipt.hash || tx.hash,
    blockNumber: blockNum,
    contractAddress,
    explorerUrl: `${SEPOLIA_EXPLORER_URL}/tx/${receipt.hash || tx.hash}`,
    registeredAt: new Date(onChainTimestamp * 1000).toISOString(),
    uploadedAt: onChainTimestamp,
    registeredBy: confirmedFrom,
    investigatorAddress: confirmedFrom,
    investigatorBadge: params.investigatorBadge || `OFFICER-${confirmedFrom.slice(2, 6).toUpperCase()}`,
    status: 0, // Pending independent verification (do not pre-mark verified before hash audit)
    zkVerified: false,
    zkProofProtocol: "Not generated (SHA-256 on-chain seal only)",
    zkProofHash: "",
    onChainVerified: false,
    custodyTimeline: [
      {
        stepName: "Evidence Seizure & Collection",
        description: `Seized evidence: ${fileName} (SHA-256: ${sha256Hash})`,
        actor: params.investigatorBadge || confirmedFrom,
        location: params.location || "Forensics Command Lab",
        timestamp: onChainTimestamp
      },
      {
        stepName: "Pinata IPFS Decentralized Pinning",
        description: `Immutable CID pinned: ${cid}`,
        actor: "Pinata IPFS Gateway",
        location: "InterPlanetary File System (IPFS)",
        timestamp: onChainTimestamp
      },
      {
        stepName: "Committed On-Chain (Ethereum Sepolia)",
        description: `Sealed in Sepolia Block #${blockNum} (Tx: ${receipt.hash || tx.hash})`,
        actor: confirmedFrom,
        location: "Ethereum Sepolia (Chain ID: 11155111)",
        timestamp: onChainTimestamp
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
// GET EVIDENCE DIRECTLY FROM ETHEREUM SEPOLIA (NO FAKE FALLBACK)
// =====================================================

export async function getEvidenceFromBlockchain(evidenceId) {
  const cleanId = (evidenceId || "").trim();
  if (!cleanId) {
    throw new Error("Evidence ID is required.");
  }

  let readProvider = null;

  // Prefer MetaMask provider if already connected on Sepolia; otherwise use read-only Sepolia RPC
  const ethereum = getMetaMaskProvider();
  if (ethereum) {
    try {
      const mmProvider = new ethers.BrowserProvider(ethereum);
      const net = await mmProvider.getNetwork();
      if (net.chainId === SEPOLIA_CHAIN_ID_DEC) {
        readProvider = mmProvider;
      }
    } catch (_) {}
  }

  if (!readProvider) {
    readProvider = getSepoliaReadProvider();
  }

  const contractCheck = await checkContractAccessible(readProvider);
  if (!contractCheck.accessible) {
    throw new Error(contractCheck.reason);
  }

  const contract = new ethers.Contract(
    CONTRACT_ADDRESS,
    EVIDENCE_STORAGE_ABI,
    readProvider
  );

  const result = await contract.getEvidence(cleanId);

  return {
    evidenceId: result[0],
    cid: result[1],
    sha256Hash: result[2],
    fileName: result[3],
    metadata: result[4],
    timestamp: Number(result[5]),
    registeredBy: result[6],
    contractAddress: CONTRACT_ADDRESS,
    network: SEPOLIA_NETWORK_NAME,
    chainId: "11155111"
  };
}

// =====================================================
// VERIFY EVIDENCE HASH AGAINST ON-CHAIN RECORD
// =====================================================

export async function verifyEvidenceHash(evidenceId, submittedHash) {
  const cleanId = (evidenceId || "").trim();
  if (!cleanId) {
    throw new Error("Evidence ID is required.");
  }

  const blockchainEvidence = await getEvidenceFromBlockchain(cleanId);
  const normalizedOnChain = normalizeSha256(blockchainEvidence.sha256Hash);
  const normalizedSubmitted = normalizeSha256(submittedHash);

  // Never report VERIFIED without actually comparing hashes
  if (!normalizedSubmitted) {
    return {
      verified: false,
      isMatch: false,
      status: "UNVERIFIED_NO_HASH",
      reason: "On-chain record found on Ethereum Sepolia, but no current file SHA-256 hash was provided to compare.",
      evidenceId: blockchainEvidence.evidenceId,
      blockchainHash: blockchainEvidence.sha256Hash,
      currentHash: "",
      cid: blockchainEvidence.cid,
      fileName: blockchainEvidence.fileName,
      metadata: blockchainEvidence.metadata,
      timestamp: blockchainEvidence.timestamp,
      registeredBy: blockchainEvidence.registeredBy,
      contractAddress: blockchainEvidence.contractAddress,
      network: blockchainEvidence.network
    };
  }

  const isValid = Boolean(normalizedOnChain && normalizedOnChain === normalizedSubmitted);

  return {
    verified: isValid,
    isMatch: isValid,
    status: isValid ? "VERIFIED" : "TAMPERED",
    reason: isValid
      ? "SHA-256 hash matches the immutable record stored on Ethereum Sepolia."
      : "SHA-256 hash mismatch! Submitted file hash does not match the on-chain Ethereum Sepolia record.",
    evidenceId: blockchainEvidence.evidenceId,
    blockchainHash: blockchainEvidence.sha256Hash,
    currentHash: submittedHash,
    cid: blockchainEvidence.cid,
    fileName: blockchainEvidence.fileName,
    metadata: blockchainEvidence.metadata,
    timestamp: blockchainEvidence.timestamp,
    registeredBy: blockchainEvidence.registeredBy,
    contractAddress: blockchainEvidence.contractAddress,
    network: blockchainEvidence.network
  };
}

// =====================================================
// LOCAL CUSTODY LOG HELPER
// =====================================================

export function addCustodyStepToRecord(evidenceId, custodyStep) {
  const records = getStoredEvidence();
  const nowEpoch = Math.floor(Date.now() / 1000);

  const updatedRecords = records.map((record) => {
    if (record.evidenceId !== evidenceId && record.id !== evidenceId) {
      return record;
    }

    const custodyHistory = record.custodyTimeline || record.custodyHistory || [];
    return {
      ...record,
      custodyTimeline: [
        ...custodyHistory,
        {
          ...custodyStep,
          timestamp: custodyStep.timestamp || nowEpoch
        }
      ]
    };
  });

  saveStoredEvidence(updatedRecords);

  return updatedRecords.find(
    (record) => record.evidenceId === evidenceId || record.id === evidenceId
  );
}

export function getEvidenceRecord(evidenceId) {
  const records = getStoredEvidence();
  return records.find(
    (record) => record.evidenceId === evidenceId || record.id === evidenceId
  );
}

export function loadPersistedRecords() {
  return getStoredEvidence();
}

export async function connectMetaMaskWallet() {
  return connectMetaMask({ requireSepolia: false, autoSwitch: true });
}

export async function verifyEvidenceHashAdapter({
  evidenceId,
  submittedHash,
  auditorBadge
}) {
  const result = await verifyEvidenceHash(evidenceId, submittedHash);
  const localRecords = getStoredEvidence();
  const existing = localRecords.find((r) => r.evidenceId === evidenceId || r.id === evidenceId) || null;
  const nowEpoch = Math.floor(Date.now() / 1000);

  const auditEntry = {
    action: result.status,
    auditorBadge: auditorBadge || "Unknown",
    blockchainHash: result.blockchainHash,
    currentHash: result.currentHash,
    verified: result.verified,
    reason: result.reason,
    timestamp: new Date(nowEpoch * 1000).toISOString()
  };

  let nextStatus = 0; // Pending
  if (result.status === "VERIFIED") nextStatus = 1;
  if (result.status === "TAMPERED") nextStatus = 2;

  let record;
  if (existing) {
    record = {
      ...existing,
      cid: result.cid || existing.cid,
      sha256Hash: result.blockchainHash || existing.sha256Hash,
      hashCommitment: result.blockchainHash || existing.hashCommitment,
      registeredBy: result.registeredBy || existing.registeredBy,
      uploadedAt: result.timestamp || existing.uploadedAt,
      integrityStatus: result.status.toLowerCase(),
      status: nextStatus,
      auditHistory: [...(existing.auditHistory || []), auditEntry],
      custodyTimeline: [
        ...(existing.custodyTimeline || []),
        {
          stepName:
            result.status === "VERIFIED"
              ? "Integrity Verified On-Chain (Ethereum Sepolia)"
              : result.status === "TAMPERED"
              ? "Tamper Alert: Hash Mismatch Detected"
              : "On-Chain Record Checked (Hash Missing)",
          description: result.reason,
          actor: auditorBadge || "Auditor",
          location: "Ethereum Sepolia (Chain ID: 11155111)",
          timestamp: nowEpoch
        }
      ]
    };
    const updated = localRecords.map((r) =>
      (r.evidenceId === evidenceId || r.id === evidenceId) ? record : r
    );
    saveStoredEvidence(updated);
  } else {
    record = {
      evidenceId: result.evidenceId,
      id: result.evidenceId,
      cid: result.cid,
      fileName: result.fileName,
      sha256Hash: result.blockchainHash,
      hashCommitment: result.blockchainHash,
      registeredBy: result.registeredBy,
      uploadedAt: result.timestamp,
      status: nextStatus,
      integrityStatus: result.status.toLowerCase(),
      auditHistory: [auditEntry]
    };
  }

  return { record, isMatch: result.verified, status: result.status, reason: result.reason, onChain: result };
}

export function addCustodyStepAdapter(stepData) {
  const { evidenceId, id, ...step } = stepData;
  const targetId = evidenceId || id;
  return addCustodyStepToRecord(targetId, step);
}
