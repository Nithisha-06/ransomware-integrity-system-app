export const EVIDENCE_INTEGRITY_ABI = [
  {
    "inputs": [],
    "stateMutability": "nonpayable",
    "type": "constructor"
  },
  {
    "anonymous": false,
    "inputs": [
      { "indexed": true, "internalType": "uint256", "name": "id", "type": "uint256" },
      { "indexed": false, "internalType": "string", "name": "stepName", "type": "string" },
      { "indexed": false, "internalType": "string", "name": "actor", "type": "string" },
      { "indexed": false, "internalType": "string", "name": "location", "type": "string" },
      { "indexed": false, "internalType": "uint256", "name": "timestamp", "type": "uint256" }
    ],
    "name": "CustodyStepAppended",
    "type": "event"
  },
  {
    "anonymous": false,
    "inputs": [
      { "indexed": true, "internalType": "uint256", "name": "id", "type": "uint256" },
      { "indexed": false, "internalType": "string", "name": "caseId", "type": "string" },
      { "indexed": true, "internalType": "bytes32", "name": "hashCommitment", "type": "bytes32" },
      { "indexed": true, "internalType": "address", "name": "investigator", "type": "address" },
      { "indexed": false, "internalType": "uint256", "name": "blockNumber", "type": "uint256" },
      { "indexed": false, "internalType": "uint256", "name": "timestamp", "type": "uint256" }
    ],
    "name": "EvidenceRegistered",
    "type": "event"
  },
  {
    "anonymous": false,
    "inputs": [
      { "indexed": true, "internalType": "uint256", "name": "id", "type": "uint256" },
      { "indexed": false, "internalType": "enum EvidenceIntegrity.VerificationStatus", "name": "oldStatus", "type": "uint8" },
      { "indexed": false, "internalType": "enum EvidenceIntegrity.VerificationStatus", "name": "newStatus", "type": "uint8" },
      { "indexed": false, "internalType": "bytes32", "name": "submittedHash", "type": "bytes32" },
      { "indexed": false, "internalType": "address", "name": "verifiedBy", "type": "address" },
      { "indexed": false, "internalType": "uint256", "name": "timestamp", "type": "uint256" }
    ],
    "name": "EvidenceStatusUpdated",
    "type": "event"
  },
  {
    "anonymous": false,
    "inputs": [
      { "indexed": true, "internalType": "uint256", "name": "id", "type": "uint256" },
      { "indexed": false, "internalType": "bytes32", "name": "zkProofHash", "type": "bytes32" },
      { "indexed": false, "internalType": "bool", "name": "zkVerified", "type": "bool" },
      { "indexed": false, "internalType": "uint256", "name": "timestamp", "type": "uint256" }
    ],
    "name": "ZKProofUpdated",
    "type": "event"
  },
  {
    "inputs": [
      { "internalType": "uint256", "name": "id", "type": "uint256" },
      { "internalType": "string", "name": "stepName", "type": "string" },
      { "internalType": "string", "name": "description", "type": "string" },
      { "internalType": "string", "name": "location", "type": "string" }
    ],
    "name": "addCustodyStep",
    "outputs": [],
    "stateMutability": "nonpayable",
    "type": "function"
  },
  {
    "inputs": [],
    "name": "admin",
    "outputs": [{ "internalType": "address", "name": "", "type": "address" }],
    "stateMutability": "view",
    "type": "function"
  },
  {
    "inputs": [{ "internalType": "uint256", "name": "id", "type": "uint256" }],
    "name": "getCustodyTimeline",
    "outputs": [
      {
        "components": [
          { "internalType": "string", "name": "stepName", "type": "string" },
          { "internalType": "string", "name": "description", "type": "string" },
          { "internalType": "string", "name": "actor", "type": "string" },
          { "internalType": "string", "name": "location", "type": "string" },
          { "internalType": "uint256", "name": "timestamp", "type": "uint256" },
          { "internalType": "bytes32", "name": "stepHash", "type": "bytes32" }
        ],
        "internalType": "struct EvidenceIntegrity.CustodyStep[]",
        "name": "",
        "type": "tuple[]"
      }
    ],
    "stateMutability": "view",
    "type": "function"
  },
  {
    "inputs": [{ "internalType": "uint256", "name": "id", "type": "uint256" }],
    "name": "getEvidence",
    "outputs": [
      { "internalType": "uint256", "name": "recordId", "type": "uint256" },
      { "internalType": "string", "name": "caseId", "type": "string" },
      { "internalType": "string", "name": "evidenceType", "type": "string" },
      { "internalType": "bytes32", "name": "hashCommitment", "type": "bytes32" },
      { "internalType": "uint256", "name": "uploadedAt", "type": "uint256" },
      { "internalType": "uint256", "name": "blockNumber", "type": "uint256" },
      { "internalType": "address", "name": "investigatorAddress", "type": "address" },
      { "internalType": "string", "name": "investigatorBadge", "type": "string" },
      { "internalType": "enum EvidenceIntegrity.VerificationStatus", "name": "status", "type": "uint8" },
      { "internalType": "bytes32", "name": "zkProofHash", "type": "bytes32" },
      { "internalType": "bool", "name": "zkVerified", "type": "bool" },
      { "internalType": "string", "name": "zkProofProtocol", "type": "string" },
      { "internalType": "uint256", "name": "custodyStepCount", "type": "uint256" }
    ],
    "stateMutability": "view",
    "type": "function"
  },
  {
    "inputs": [],
    "name": "getTotalRecords",
    "outputs": [{ "internalType": "uint256", "name": "", "type": "uint256" }],
    "stateMutability": "view",
    "type": "function"
  },
  {
    "inputs": [],
    "name": "nextEvidenceId",
    "outputs": [{ "internalType": "uint256", "name": "", "type": "uint256" }],
    "stateMutability": "view",
    "type": "function"
  },
  {
    "inputs": [
      { "internalType": "string", "name": "caseId", "type": "string" },
      { "internalType": "string", "name": "evidenceType", "type": "string" },
      { "internalType": "bytes32", "name": "hashCommitment", "type": "bytes32" },
      { "internalType": "string", "name": "investigatorBadge", "type": "string" },
      { "internalType": "bytes32", "name": "zkProofHash", "type": "bytes32" },
      { "internalType": "string", "name": "zkProofProtocol", "type": "string" },
      { "internalType": "string", "name": "initialLocation", "type": "string" },
      { "internalType": "string", "name": "initialNotes", "type": "string" }
    ],
    "name": "registerEvidence",
    "outputs": [{ "internalType": "uint256", "name": "", "type": "uint256" }],
    "stateMutability": "nonpayable",
    "type": "function"
  },
  {
    "inputs": [
      { "internalType": "uint256", "name": "id", "type": "uint256" },
      { "internalType": "bytes32", "name": "submittedHash", "type": "bytes32" }
    ],
    "name": "verifyEvidence",
    "outputs": [
      { "internalType": "enum EvidenceIntegrity.VerificationStatus", "name": "", "type": "uint8" }
    ],
    "stateMutability": "nonpayable",
    "type": "function"
  }
];

export default EVIDENCE_INTEGRITY_ABI;
