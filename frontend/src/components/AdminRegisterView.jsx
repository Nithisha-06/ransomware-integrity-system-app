import React, { useState } from "react";
import {
  ShieldAlert,
  UploadCloud,
  FileCheck2,
  Lock,
  Cpu,
  Sparkles,
  CheckCircle2,
  Terminal,
  FileText,
  AlertCircle,
  EyeOff,
  Wallet
} from "lucide-react";
import { computeClientSHA256, formatBlockchainError } from "../services/blockchainService";

export function AdminRegisterView({
  onRegisterEvidence,
  walletAccount,
  walletSigner,
  blockNumber,
  onConnectWallet
}) {
  const [caseId, setCaseId] = useState("");
  const [evidenceType, setEvidenceType] = useState("Ransomware Binary (.exe / .dll)");
  const [hashCommitment, setHashCommitment] = useState("");
  const [ipfsCid, setIpfsCid] = useState("");
  const [investigatorBadge, setInvestigatorBadge] = useState("");
  const [seizureLocation, setSeizureLocation] = useState("");
  const [custodyNotes, setCustodyNotes] = useState("");

  const [selectedFileName, setSelectedFileName] = useState("");
  const [selectedFileSize, setSelectedFileSize] = useState(null);
  const [isHashing, setIsHashing] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submissionSuccess, setSubmissionSuccess] = useState(null);
  const [errorMessage, setErrorMessage] = useState("");

  // Handle client-side file selection & real SHA-256 computation
  const handleFileSelect = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setErrorMessage("");
    setSelectedFileName(file.name);
    setSelectedFileSize((file.size / (1024 * 1024)).toFixed(2));
    try {
      setIsHashing(true);
      const digest = await computeClientSHA256(file);
      setHashCommitment(digest);
    } catch (hashErr) {
      console.error("SHA-256 hashing failed:", hashErr);
      setErrorMessage("Failed to calculate SHA-256 hash: " + hashErr.message);
    } finally {
      setIsHashing(false);
    }
  };

  // Form submission
  const handleSubmit = async (e) => {
    e.preventDefault();
    setErrorMessage("");
    setSubmissionSuccess(null);

    if (!caseId.trim()) {
      setErrorMessage("Case ID is required.");
      return;
    }

    if (!ipfsCid.trim()) {
      setErrorMessage("A real IPFS CID is required to register on Ethereum Sepolia. Upload via Pinata/IPFS first or paste a valid CID.");
      return;
    }

    if (!hashCommitment.trim()) {
      setErrorMessage("A 64-character SHA-256 hash is required. Select an evidence file to compute it locally or paste it.");
      return;
    }

    try {
      setIsSubmitting(true);
      const newRecord = await onRegisterEvidence({
        caseId: caseId.trim(),
        evidenceId: caseId.trim(),
        fileName: selectedFileName || "evidence.bin",
        cid: ipfsCid.trim(),
        evidenceType,
        sha256Hash: hashCommitment.trim(),
        hashCommitment: hashCommitment.trim(),
        investigatorBadge: investigatorBadge.trim() || (walletAccount ? `OFFICER-${walletAccount.slice(2, 6)}` : "INV-CYBER-01"),
        location: seizureLocation.trim() || "Forensics Command Lab",
        notes: custodyNotes.trim() || "Digital evidence seized and cryptographically committed on-chain.",
        walletSigner,
        currentBlockNumber: blockNumber
      });

      setIsSubmitting(false);
      setSubmissionSuccess(newRecord);

      // Reset form fields
      setCaseId("");
      setHashCommitment("");
      setIpfsCid("");
      setSelectedFileName("");
      setSelectedFileSize(null);
      setSeizureLocation("");
      setCustodyNotes("");
    } catch (err) {
      console.error("Registration error:", err);
      const errorMsg = formatBlockchainError(err);
      setErrorMessage("Failed to register evidence: " + errorMsg);
      setIsSubmitting(false);
    }
  };

  return (
    <div style={{ maxWidth: "860px", margin: "0 auto", display: "flex", flexDirection: "column", gap: "24px" }}>
      {/* Admin Title Card */}
      <div className="cyber-card" style={{ padding: "20px 24px" }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "12px" }}>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              <span style={{ fontSize: "1.2rem", fontWeight: "800", color: "#fff" }}>
                Admin Evidence Registration Console
              </span>
              <span className="status-pill status-pending" style={{ fontSize: "0.65rem" }}>
                Authorized Officers Only
              </span>
            </div>
            <p style={{ fontSize: "0.8rem", color: "var(--text-muted)", marginTop: "4px" }}>
              Commit cryptographic hashes to the blockchain ledger. Raw evidence payloads are never uploaded.
            </p>
          </div>

          {walletAccount ? (
            <div style={{
              display: "flex",
              alignItems: "center",
              gap: "8px",
              background: "rgba(0, 255, 157, 0.1)",
              border: "1px solid rgba(0, 255, 157, 0.3)",
              padding: "6px 12px",
              borderRadius: "var(--radius-sm)",
              fontSize: "0.75rem",
              fontFamily: "var(--font-mono)",
              color: "var(--emerald-verified)"
            }}>
              <CheckCircle2 size={14} />
              <span>MetaMask Signer Active: {walletAccount.slice(0, 6)}...{walletAccount.slice(-4)}</span>
            </div>
          ) : (
            <button
              type="button"
              onClick={onConnectWallet}
              className="cyber-btn cyber-btn-primary"
              style={{ fontSize: "0.78rem" }}
            >
              <Wallet size={14} />
              <span>Connect MetaMask for On-Chain Signing</span>
            </button>
          )}
        </div>
      </div>

      {/* Strict Privacy Notice */}
      <div style={{
        background: "rgba(0, 240, 255, 0.05)",
        border: "1px solid var(--border-subtle)",
        borderRadius: "var(--radius-md)",
        padding: "14px 18px",
        display: "flex",
        alignItems: "center",
        gap: "12px"
      }}>
        <EyeOff size={20} color="var(--cyan-primary)" />
        <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", lineHeight: "1.4" }}>
          <strong>Zero-Exposure Security Guarantee:</strong> Any file selected below is processed <em>100% locally</em> in your browser's WebCrypto enclave. 
          The raw bytes will never leave your workstation. Only the resulting SHA-256 pre-image commitment and Zero-Knowledge witness are broadcasted.
        </div>
      </div>

      {/* Success Notification */}
      {submissionSuccess && (
        <div style={{
          background: "rgba(0, 255, 157, 0.12)",
          border: "1px solid var(--emerald-verified)",
          borderRadius: "var(--radius-md)",
          padding: "16px 20px",
          display: "flex",
          alignItems: "center",
          gap: "14px"
        }}>
          <CheckCircle2 size={24} color="var(--emerald-verified)" />
          <div>
            <div style={{ fontSize: "0.9rem", fontWeight: "700", color: "var(--emerald-verified)" }}>
              Evidence Successfully Sealed On-Chain!
            </div>
            <div style={{ fontSize: "0.8rem", color: "var(--text-muted)", marginTop: "2px" }}>
              Case <strong style={{ color: "#fff" }}>{submissionSuccess.caseId}</strong> sealed into Ethereum Sepolia Block #{submissionSuccess.blockNumber}.
              {submissionSuccess.txHash && (
                <>
                  {" "}
                  <a
                    href={`https://sepolia.etherscan.io/tx/${submissionSuccess.txHash}`}
                    target="_blank"
                    rel="noreferrer"
                    style={{ color: "var(--cyan-primary)", textDecoration: "underline", fontFamily: "var(--font-mono)" }}
                  >
                    View Tx ({submissionSuccess.txHash.slice(0, 10)}...)
                  </a>
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Error Notification */}
      {errorMessage && (
        <div style={{
          background: "rgba(255, 51, 102, 0.12)",
          border: "1px solid var(--crimson-tampered)",
          borderRadius: "var(--radius-md)",
          padding: "14px 18px",
          display: "flex",
          alignItems: "center",
          gap: "12px"
        }}>
          <AlertCircle size={20} color="var(--crimson-tampered)" />
          <div style={{ fontSize: "0.8rem", color: "var(--crimson-tampered)" }}>
            {errorMessage}
          </div>
        </div>
      )}

      {/* Registration Form */}
      <form onSubmit={handleSubmit} className="cyber-card" style={{ padding: "24px", display: "flex", flexDirection: "column", gap: "20px" }}>
        {/* Case ID and Evidence Category */}
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px" }}>
          <div>
            <label style={{ fontSize: "0.78rem", fontWeight: "600", color: "var(--text-muted)", display: "block", marginBottom: "6px" }}>
              Case ID / Identifier *
            </label>
            <input
              type="text"
              placeholder="e.g. CASE-2026-RANSOM-401"
              value={caseId}
              onChange={(e) => setCaseId(e.target.value)}
              required
              style={{
                width: "100%",
                background: "rgba(6, 9, 17, 0.8)",
                border: "1px solid var(--border-subtle)",
                borderRadius: "var(--radius-sm)",
                padding: "10px 14px",
                color: "#fff",
                fontSize: "0.85rem",
                fontFamily: "var(--font-mono)",
                outline: "none"
              }}
            />
          </div>

          <div>
            <label style={{ fontSize: "0.78rem", fontWeight: "600", color: "var(--text-muted)", display: "block", marginBottom: "6px" }}>
              Evidence Classification *
            </label>
            <select
              value={evidenceType}
              onChange={(e) => setEvidenceType(e.target.value)}
              style={{
                width: "100%",
                background: "rgba(6, 9, 17, 0.8)",
                border: "1px solid var(--border-subtle)",
                borderRadius: "var(--radius-sm)",
                padding: "10px 14px",
                color: "#fff",
                fontSize: "0.85rem",
                outline: "none"
              }}
            >
              <option value="Ransomware Binary (.exe / .dll)">Ransomware Binary (.exe / .dll)</option>
              <option value="Volatile Memory Dump (RAW RAM)">Volatile Memory Dump (RAW RAM)</option>
              <option value="Disk Image (E01 / RAW DD)">Disk Image (E01 / RAW DD)</option>
              <option value="Network PCAP Packet Stream">Network PCAP Packet Stream</option>
              <option value="Encrypted Security Event Logs">Encrypted Security Event Logs</option>
              <option value="Mobile Device Physical Extraction">Mobile Device Physical Extraction</option>
            </select>
          </div>
        </div>

        {/* Client-Side File Hasher Drag/Drop Area */}
        <div>
          <label style={{ fontSize: "0.78rem", fontWeight: "600", color: "var(--text-muted)", display: "block", marginBottom: "6px" }}>
            Evidence File Selection
          </label>
          <div style={{
            border: "2px dashed var(--border-highlight)",
            borderRadius: "var(--radius-md)",
            padding: "24px 20px",
            textAlign: "center",
            background: "rgba(6, 9, 17, 0.5)",
            cursor: "pointer",
            transition: "all 0.2s ease"
          }}>
            <input
              type="file"
              id="adminEvidenceFile"
              onChange={handleFileSelect}
              style={{ display: "none" }}
            />
            <label htmlFor="adminEvidenceFile" style={{ cursor: "pointer", display: "block" }}>
              <div style={{ color: "var(--cyan-primary)", marginBottom: "8px" }}>
                <UploadCloud size={36} style={{ margin: "0 auto" }} />
              </div>
              <div style={{ fontSize: "0.9rem", color: "#fff", fontWeight: "600" }}>
                {selectedFileName
                  ? `Selected: ${selectedFileName} (${selectedFileSize} MB)`
                  : "Click to select or drop evidence file"}
              </div>
              <div style={{ fontSize: "0.75rem", color: "var(--text-dim)", marginTop: "4px" }}>
                Select forensic evidence file to attach to case registration.
              </div>
            </label>
          </div>
        </div>

        {/* Hash Commitment Input (Pre-filled from file or manually entered) */}
        <div>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "6px" }}>
            <label style={{ fontSize: "0.78rem", fontWeight: "600", color: "var(--text-muted)" }}>
              SHA-256 File Hash * {isHashing ? "(Calculating locally...)" : "(Auto-computed from selected file)"}
            </label>
            <span style={{ fontSize: "0.7rem", color: "var(--text-dim)", fontFamily: "var(--font-mono)" }}>
              64-char SHA-256 Hex
            </span>
          </div>
          <input
            type="text"
            placeholder="Select a file above or paste a 64-character SHA-256 hex digest"
            value={hashCommitment}
            onChange={(e) => setHashCommitment(e.target.value)}
            required
            style={{
              width: "100%",
              background: "rgba(6, 9, 17, 0.9)",
              border: "1px solid var(--border-subtle)",
              borderRadius: "var(--radius-sm)",
              padding: "10px 14px",
              color: "var(--cyan-primary)",
              fontSize: "0.85rem",
              fontFamily: "var(--font-mono)",
              outline: "none"
            }}
          />
        </div>

        {/* Real IPFS CID Input (Never fabricated) */}
        <div>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "6px" }}>
            <label style={{ fontSize: "0.78rem", fontWeight: "600", color: "var(--text-muted)" }}>
              Real IPFS CID (Pinata) *
            </label>
            <span style={{ fontSize: "0.7rem", color: "var(--text-dim)", fontFamily: "var(--font-mono)" }}>
              No fake or local CIDs allowed
            </span>
          </div>
          <input
            type="text"
            placeholder="e.g. bafkrei... (obtained after pinning to Pinata/IPFS)"
            value={ipfsCid}
            onChange={(e) => setIpfsCid(e.target.value)}
            required
            style={{
              width: "100%",
              background: "rgba(6, 9, 17, 0.9)",
              border: "1px solid var(--border-subtle)",
              borderRadius: "var(--radius-sm)",
              padding: "10px 14px",
              color: "var(--cyan-primary)",
              fontSize: "0.85rem",
              fontFamily: "var(--font-mono)",
              outline: "none"
            }}
          />
        </div>

        {/* Investigator Badge and Location */}
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px" }}>
          <div>
            <label style={{ fontSize: "0.78rem", fontWeight: "600", color: "var(--text-muted)", display: "block", marginBottom: "6px" }}>
              Investigator Officer Badge / ID
            </label>
            <input
              type="text"
              placeholder="e.g. DET-8842 (Cyber Response Unit)"
              value={investigatorBadge}
              onChange={(e) => setInvestigatorBadge(e.target.value)}
              style={{
                width: "100%",
                background: "rgba(6, 9, 17, 0.8)",
                border: "1px solid var(--border-subtle)",
                borderRadius: "var(--radius-sm)",
                padding: "10px 14px",
                color: "#fff",
                fontSize: "0.85rem",
                outline: "none"
              }}
            />
          </div>

          <div>
            <label style={{ fontSize: "0.78rem", fontWeight: "600", color: "var(--text-muted)", display: "block", marginBottom: "6px" }}>
              Seizure Location / Facility
            </label>
            <input
              type="text"
              placeholder="e.g. Datacenter Vault - Munich, Server #02"
              value={seizureLocation}
              onChange={(e) => setSeizureLocation(e.target.value)}
              style={{
                width: "100%",
                background: "rgba(6, 9, 17, 0.8)",
                border: "1px solid var(--border-subtle)",
                borderRadius: "var(--radius-sm)",
                padding: "10px 14px",
                color: "#fff",
                fontSize: "0.85rem",
                outline: "none"
              }}
            />
          </div>
        </div>

        {/* Custody Initial Notes */}
        <div>
          <label style={{ fontSize: "0.78rem", fontWeight: "600", color: "var(--text-muted)", display: "block", marginBottom: "6px" }}>
            Initial Chain-of-Custody Logging Notes
          </label>
          <textarea
            rows={3}
            placeholder="Document physical seizure conditions, write-blocker serial number, packaging integrity seal..."
            value={custodyNotes}
            onChange={(e) => setCustodyNotes(e.target.value)}
            style={{
              width: "100%",
              background: "rgba(6, 9, 17, 0.8)",
              border: "1px solid var(--border-subtle)",
              borderRadius: "var(--radius-sm)",
              padding: "10px 14px",
              color: "#fff",
              fontSize: "0.85rem",
              outline: "none",
              resize: "vertical"
            }}
          />
        </div>

        {/* ZK-Proof Preview Box */}
        <div style={{
          background: "rgba(167, 139, 250, 0.06)",
          border: "1px solid rgba(167, 139, 250, 0.25)",
          borderRadius: "var(--radius-sm)",
          padding: "12px 16px",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between"
        }}>
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <Sparkles size={18} color="var(--violet-zk)" />
            <div>
              <div style={{ fontSize: "0.8rem", fontWeight: "700", color: "var(--violet-zk)" }}>
                Auto-Generating Groth16 zk-SNARK Witness
              </div>
              <div style={{ fontSize: "0.72rem", color: "var(--text-dim)" }}>
                Curve BN254 &bull; Poseidon Pre-Image Leaf &bull; Case Merkle Tree Inclusion
              </div>
            </div>
          </div>
          <span className="status-pill status-zk" style={{ fontSize: "0.68rem" }}>
            ZK-Ready
          </span>
        </div>

        {/* Submit Button */}
        <button
          type="submit"
          disabled={isSubmitting || isHashing}
          className="cyber-btn cyber-btn-primary"
          style={{ padding: "14px", fontSize: "0.95rem", width: "100%", marginTop: "8px" }}
        >
          <Lock size={18} />
          <span>
            {isSubmitting
              ? "Sealing Commitment & Mining EVM Block..."
              : "Commit Evidence to Blockchain"}
          </span>
        </button>
      </form>
    </div>
  );
}
