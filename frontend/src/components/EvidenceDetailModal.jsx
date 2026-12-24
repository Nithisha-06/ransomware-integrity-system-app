import React, { useState, useEffect } from "react";
import {
  X,
  ShieldCheck,
  AlertTriangle,
  Clock,
  Copy,
  Check,
  FileCode,
  Sparkles,
  Lock,
  ExternalLink,
  ChevronRight,
  Send,
  Database,
  Terminal,
  FileCheck2,
  AlertOctagon,
  EyeOff,
  Activity,
  ShieldAlert,
  ShieldOff,
  FileSearch,
  AlertCircle,
  Cpu
} from "lucide-react";
import {
  computeClientSHA256,
  getEvidenceFromBlockchain,
  formatBlockchainError
} from "../services/blockchainService";

export function EvidenceDetailModal({
  record,
  onClose,
  onVerifyHash,
  onAddCustodyStep
}) {
  const [copiedKey, setCopiedKey] = useState(null);
  const [testHashInput, setTestHashInput] = useState("");
  const [testFileName, setTestFileName] = useState("");
  const [isHashingFile, setIsHashingFile] = useState(false);
  const [verificationResult, setVerificationResult] = useState(null);
  const [verificationError, setVerificationError] = useState("");
  const [onChainRecord, setOnChainRecord] = useState(null);
  const [onChainLoading, setOnChainLoading] = useState(false);
  const [onChainError, setOnChainError] = useState("");

  useEffect(() => {
    let active = true;
    const id = record?.evidenceId || record?.id;
    if (!id) return undefined;

    setOnChainLoading(true);
    setOnChainError("");
    setOnChainRecord(null);

    getEvidenceFromBlockchain(id)
      .then((chainData) => {
        if (active) setOnChainRecord(chainData);
      })
      .catch((err) => {
        if (active) setOnChainError(formatBlockchainError(err));
      })
      .finally(() => {
        if (active) setOnChainLoading(false);
      });

    return () => {
      active = false;
    };
  }, [record?.evidenceId, record?.id]);

  // New custody step state
  const [showAddStepForm, setShowAddStepForm] = useState(false);
  const [newStepName, setNewStepName] = useState("");
  const [newStepDescription, setNewStepDescription] = useState("");
  const [newStepLocation, setNewStepLocation] = useState("");
  const [newStepActor, setNewStepActor] = useState("");
  const [isSubmittingStep, setIsSubmittingStep] = useState(false);

  if (!record) return null;

  const handleCopy = (text, key) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  // Client-side file hashing test
  const handleFileDrop = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;

    try {
      setIsHashingFile(true);
      setTestFileName(file.name);
      // Browser calculates SHA-256 locally. Raw file NEVER leaves browser!
      const computedHash = await computeClientSHA256(file);
      setTestHashInput(computedHash);
      setIsHashingFile(false);
    } catch (err) {
      console.error("Hashing error:", err);
      setIsHashingFile(false);
    }
  };

  // Execute live verification against Ethereum Sepolia getEvidence()
  const handleRunVerification = async () => {
    if (!testHashInput) return;
    setVerificationError("");
    setVerificationResult(null);
    try {
      const res = await onVerifyHash(record.evidenceId || record.id, testHashInput);
      setVerificationResult(res);
    } catch (err) {
      console.error("Verification failed:", err);
      setVerificationError(formatBlockchainError(err));
    }
  };

  // Handle adding custody step
  const handleAddStepSubmit = async (e) => {
    e.preventDefault();
    if (!newStepName || !newStepDescription) return;

    try {
      setIsSubmittingStep(true);
      await onAddCustodyStep({
        evidenceId: record.id,
        stepName: newStepName,
        description: newStepDescription,
        location: newStepLocation || "Secure Forensic Vault",
        actor: newStepActor || "Forensics Officer"
      });
      setIsSubmittingStep(false);
      setShowAddStepForm(false);
      setNewStepName("");
      setNewStepDescription("");
      setNewStepLocation("");
      setNewStepActor("");
    } catch (err) {
      console.error("Failed to add custody step:", err);
      setIsSubmittingStep(false);
    }
  };

  const formatDate = (epoch) => {
    if (!epoch) return "N/A";
    const date = new Date(epoch * 1000);
    return date.toLocaleString("en-US", {
      month: "short",
      day: "numeric",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit"
    });
  };

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal-content" onClick={(e) => e.stopPropagation()}>
        {/* Modal Header */}
        <div style={{
          padding: "20px 24px",
          borderBottom: "1px solid var(--border-subtle)",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          background: "rgba(10, 15, 29, 0.95)"
        }}>
          <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
            <div style={{
              width: "40px",
              height: "40px",
              borderRadius: "8px",
              background: "rgba(0, 240, 255, 0.12)",
              border: "1px solid var(--border-highlight)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              color: "var(--cyan-primary)"
            }}>
              <FileCheck2 size={22} />
            </div>
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                <span style={{ fontSize: "1.15rem", fontWeight: "800", color: "#fff", fontFamily: "var(--font-mono)" }}>
                  {record.caseId}
                </span>
                {record.status === 1 && (
                  <span className="status-pill status-verified">
                    <ShieldCheck size={12} /> Verified
                  </span>
                )}
                {record.status === 2 && (
                  <span className="status-pill status-tampered">
                    <AlertTriangle size={12} /> Tampered
                  </span>
                )}
                {record.status === 0 && (
                  <span className="status-pill status-pending">
                    <Clock size={12} /> Pending Audit
                  </span>
                )}
              </div>
              <div style={{ fontSize: "0.8rem", color: "var(--text-muted)", marginTop: "2px" }}>
                Classification: <strong style={{ color: "#fff" }}>{record.evidenceType}</strong> &bull; Record #{record.id}
              </div>
            </div>
          </div>

          <button
            onClick={onClose}
            style={{
              background: "rgba(255, 255, 255, 0.05)",
              border: "1px solid var(--border-subtle)",
              borderRadius: "6px",
              color: "var(--text-muted)",
              cursor: "pointer",
              padding: "6px",
              display: "flex",
              alignItems: "center",
              justifyContent: "center"
            }}
          >
            <X size={18} />
          </button>
        </div>

        {/* Modal Body */}
        <div style={{ padding: "24px", display: "flex", flexDirection: "column", gap: "24px" }}>
          {/* STRICT FORENSICS PRIVACY GUARANTEE BANNER */}
          <div style={{
            background: "rgba(139, 92, 246, 0.08)",
            border: "1px solid rgba(139, 92, 246, 0.3)",
            borderRadius: "var(--radius-md)",
            padding: "14px 18px",
            display: "flex",
            alignItems: "flex-start",
            gap: "14px"
          }}>
            <div style={{ color: "var(--violet-zk)", marginTop: "2px" }}>
              <EyeOff size={20} />
            </div>
            <div>
              <div style={{ fontSize: "0.85rem", fontWeight: "700", color: "var(--violet-zk)" }}>
                Strict Forensic Privacy Invariant (ISO/IEC 27037)
              </div>
              <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginTop: "4px", lineHeight: "1.4" }}>
                Raw evidence payloads (disk binaries, network PCAPs, memory RAM dumps) are <strong>never stored on-chain or displayed in this UI</strong>. 
                Court admissibility and integrity are guaranteed solely via cryptographic hash commitments and Zero-Knowledge verification proofs.
              </div>
            </div>
          </div>

          {/* SECTION 1: CRYPTOGRAPHIC COMMITMENT & BLOCK METADATA */}
          <div className="cyber-card" style={{ padding: "18px 20px" }}>
            <div style={{
              fontSize: "0.8rem",
              fontWeight: "700",
              color: "var(--cyan-primary)",
              textTransform: "uppercase",
              letterSpacing: "0.05em",
              marginBottom: "14px",
              display: "flex",
              alignItems: "center",
              gap: "8px"
            }}>
              <Terminal size={15} />
              Cryptographic Commitment & On-Chain Seal
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              {/* Full Hash Commitment */}
              <div>
                <div style={{ fontSize: "0.75rem", color: "var(--text-dim)", marginBottom: "4px" }}>
                  SHA-256 / KECCAK-256 HASH COMMITMENT (IMMUTABLE PRE-IMAGE COMMITMENT)
                </div>
                <div style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  background: "rgba(6, 9, 17, 0.9)",
                  border: "1px solid var(--border-subtle)",
                  borderRadius: "var(--radius-sm)",
                  padding: "10px 14px"
                }}>
                  <code style={{
                    fontFamily: "var(--font-mono)",
                    fontSize: "0.85rem",
                    color: "var(--cyan-primary)",
                    wordBreak: "break-all"
                  }}>
                    {record.hashCommitment}
                  </code>
                  <button
                    onClick={() => handleCopy(record.hashCommitment, "hashCommitment")}
                    title="Copy Commitment"
                    style={{
                      background: "transparent",
                      border: "none",
                      color: copiedKey === "hashCommitment" ? "var(--emerald-verified)" : "var(--text-dim)",
                      cursor: "pointer",
                      padding: "4px",
                      marginLeft: "8px"
                    }}
                  >
                    {copiedKey === "hashCommitment" ? <Check size={16} /> : <Copy size={16} />}
                  </button>
                </div>
              </div>

              {/* Block & Transaction Details Grid */}
              <div style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))",
                gap: "12px",
                marginTop: "4px"
              }}>
                <div style={{ background: "rgba(6, 9, 17, 0.6)", padding: "10px 12px", borderRadius: "6px", border: "1px solid rgba(255, 255, 255, 0.04)" }}>
                  <div style={{ fontSize: "0.7rem", color: "var(--text-dim)" }}>ETHEREUM BLOCK #</div>
                  <div style={{ fontSize: "0.95rem", fontWeight: "700", fontFamily: "var(--font-mono)", color: "#fff", marginTop: "2px" }}>
                    #{record.blockNumber}
                  </div>
                </div>

                <div style={{ background: "rgba(6, 9, 17, 0.6)", padding: "10px 12px", borderRadius: "6px", border: "1px solid rgba(255, 255, 255, 0.04)" }}>
                  <div style={{ fontSize: "0.7rem", color: "var(--text-dim)" }}>SEALING TIMESTAMP</div>
                  <div style={{ fontSize: "0.85rem", fontWeight: "600", color: "#fff", marginTop: "2px" }}>
                    {formatDate(record.uploadedAt)}
                  </div>
                </div>

                <div style={{ background: "rgba(6, 9, 17, 0.6)", padding: "10px 12px", borderRadius: "6px", border: "1px solid rgba(255, 255, 255, 0.04)" }}>
                  <div style={{ fontSize: "0.7rem", color: "var(--text-dim)" }}>SUBMITTING INVESTIGATOR</div>
                  <div style={{ fontSize: "0.8rem", fontFamily: "var(--font-mono)", color: "var(--emerald-verified)", marginTop: "2px" }}>
                    {record.investigatorBadge || record.investigatorAddress}
                  </div>
                </div>
              </div>

              {/* Live Ethereum Sepolia Contract Lookup */}
              <div style={{
                background: onChainRecord
                  ? "rgba(0, 255, 157, 0.06)"
                  : onChainError
                  ? "rgba(255, 184, 0, 0.08)"
                  : "rgba(6, 9, 17, 0.6)",
                border: `1px solid ${onChainRecord ? "rgba(0, 255, 157, 0.25)" : onChainError ? "rgba(255, 184, 0, 0.3)" : "rgba(255,255,255,0.06)"}`,
                borderRadius: "6px",
                padding: "10px 12px",
                fontSize: "0.75rem"
              }}>
                <div style={{ fontWeight: "700", color: onChainRecord ? "var(--emerald-verified)" : onChainError ? "var(--amber-pending)" : "var(--text-muted)" }}>
                  {onChainLoading
                    ? "Querying Ethereum Sepolia smart contract (getEvidence)..."
                    : onChainRecord
                    ? "Live On-Chain Record Retrieved from Ethereum Sepolia"
                    : `On-Chain Status: ${onChainError || "Not checked"}`}
                </div>
                {onChainRecord && (
                  <div style={{ marginTop: "6px", display: "flex", flexDirection: "column", gap: "3px", color: "var(--text-muted)", fontFamily: "var(--font-mono)", fontSize: "0.72rem" }}>
                    <div>Registered By: <span style={{ color: "#fff" }}>{onChainRecord.registeredBy}</span></div>
                    <div>IPFS CID: <span style={{ color: "var(--cyan-primary)", wordBreak: "break-all" }}>{onChainRecord.cid}</span></div>
                    <div>On-Chain SHA-256: <span style={{ color: "var(--cyan-primary)", wordBreak: "break-all" }}>{onChainRecord.sha256Hash}</span></div>
                    <div>Timestamp: <span style={{ color: "#fff" }}>{formatDate(onChainRecord.timestamp)}</span></div>
                  </div>
                )}
              </div>

              {/* Transaction Hash */}
              {record.txHash && (
                <div>
                  <div style={{ fontSize: "0.7rem", color: "var(--text-dim)", marginBottom: "4px" }}>
                    TRANSACTION HASH (ETHEREUM SEPOLIA)
                  </div>
                  <div style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    background: "rgba(6, 9, 17, 0.6)",
                    border: "1px solid rgba(255, 255, 255, 0.04)",
                    borderRadius: "var(--radius-sm)",
                    padding: "8px 12px"
                  }}>
                    <a
                      href={`https://sepolia.etherscan.io/tx/${record.txHash}`}
                      target="_blank"
                      rel="noreferrer"
                      style={{ fontFamily: "var(--font-mono)", fontSize: "0.8rem", color: "var(--cyan-primary)", textDecoration: "underline", wordBreak: "break-all" }}
                    >
                      {record.txHash}
                    </a>
                    <button
                      onClick={() => handleCopy(record.txHash, "txHash")}
                      style={{
                        background: "transparent",
                        border: "none",
                        color: copiedKey === "txHash" ? "var(--emerald-verified)" : "var(--text-dim)",
                        cursor: "pointer",
                        padding: "2px"
                      }}
                    >
                      {copiedKey === "txHash" ? <Check size={14} /> : <Copy size={14} />}
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* SECTION 2: ZERO-KNOWLEDGE PROOF VALIDATION RESULT */}
          <div className="cyber-card" style={{ padding: "18px 20px", borderColor: "rgba(167, 139, 250, 0.3)" }}>
            <div style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              marginBottom: "14px"
            }}>
              <div style={{
                fontSize: "0.8rem",
                fontWeight: "700",
                color: "var(--violet-zk)",
                textTransform: "uppercase",
                letterSpacing: "0.05em",
                display: "flex",
                alignItems: "center",
                gap: "8px"
              }}>
                <Sparkles size={15} />
                Zero-Knowledge Proof Validation Result
              </div>

              {record.zkVerified ? (
                <span className="status-pill status-zk">
                  <ShieldCheck size={12} />
                  <span>ZK-SNARK VERIFIED</span>
                </span>
              ) : (
                <span className="status-pill status-tampered">
                  <AlertTriangle size={12} />
                  <span>ZK VERIFICATION FAILED</span>
                </span>
              )}
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <div style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
                gap: "12px"
              }}>
                <div style={{ background: "rgba(6, 9, 17, 0.7)", padding: "10px 12px", borderRadius: "6px" }}>
                  <div style={{ fontSize: "0.7rem", color: "var(--text-dim)" }}>PROVER PROTOCOL</div>
                  <div style={{ fontSize: "0.85rem", fontWeight: "700", color: "#fff", marginTop: "2px", fontFamily: "var(--font-mono)" }}>
                    {record.zkProofProtocol || "Groth16 / BN254 zk-SNARK"}
                  </div>
                </div>

                <div style={{ background: "rgba(6, 9, 17, 0.7)", padding: "10px 12px", borderRadius: "6px" }}>
                  <div style={{ fontSize: "0.7rem", color: "var(--text-dim)" }}>MATHEMATICAL PREDICATE</div>
                  <div style={{ fontSize: "0.8rem", color: "var(--emerald-verified)", marginTop: "2px", fontFamily: "var(--font-mono)" }}>
                    Poseidon(Witness) = HashCommitment
                  </div>
                </div>
              </div>

              {/* ZK Proof Digest */}
              <div>
                <div style={{ fontSize: "0.7rem", color: "var(--text-dim)", marginBottom: "4px" }}>
                  ZK-PROOF DIGEST (PUBLIC WITNESS COMMITMENT)
                </div>
                <div style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  background: "rgba(6, 9, 17, 0.8)",
                  border: "1px solid rgba(167, 139, 250, 0.2)",
                  borderRadius: "var(--radius-sm)",
                  padding: "8px 12px"
                }}>
                  <code style={{ fontFamily: "var(--font-mono)", fontSize: "0.8rem", color: "var(--violet-zk)" }}>
                    {record.zkProofHash}
                  </code>
                  <button
                    onClick={() => handleCopy(record.zkProofHash, "zkProofHash")}
                    style={{
                      background: "transparent",
                      border: "none",
                      color: copiedKey === "zkProofHash" ? "var(--emerald-verified)" : "var(--text-dim)",
                      cursor: "pointer",
                      padding: "2px"
                    }}
                  >
                    {copiedKey === "zkProofHash" ? <Check size={14} /> : <Copy size={14} />}
                  </button>
                </div>
              </div>

              <div style={{
                fontSize: "0.75rem",
                color: "var(--text-muted)",
                background: "rgba(255, 255, 255, 0.02)",
                padding: "8px 12px",
                borderRadius: "6px",
                borderLeft: "3px solid var(--violet-zk)"
              }}>
                <strong>Zero-Knowledge Assurance:</strong> Validates mathematical possession of the pre-image and adherence to the forensic case state without exposing cryptographic secrets or evidence payload.
              </div>
            </div>
          </div>

          {/* SECTION 3: CHAIN-OF-CUSTODY TIMELINE */}
          <div className="cyber-card" style={{ padding: "18px 20px" }}>
            <div style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              marginBottom: "16px"
            }}>
              <div style={{
                fontSize: "0.8rem",
                fontWeight: "700",
                color: "var(--cyan-primary)",
                textTransform: "uppercase",
                letterSpacing: "0.05em",
                display: "flex",
                alignItems: "center",
                gap: "8px"
              }}>
                <Database size={15} />
                Chain-of-Custody Immutable Timeline
              </div>

              <button
                onClick={() => setShowAddStepForm(!showAddStepForm)}
                className="cyber-btn cyber-btn-outline"
                style={{ fontSize: "0.75rem", padding: "5px 10px" }}
              >
                {showAddStepForm ? "Cancel Step" : "+ Append Custody Transfer"}
              </button>
            </div>

            {/* Optional Form to Add Custody Step */}
            {showAddStepForm && (
              <form onSubmit={handleAddStepSubmit} style={{
                background: "rgba(6, 9, 17, 0.9)",
                border: "1px solid var(--border-highlight)",
                borderRadius: "var(--radius-sm)",
                padding: "16px",
                marginBottom: "20px",
                display: "flex",
                flexDirection: "column",
                gap: "12px"
              }}>
                <div style={{ fontSize: "0.85rem", fontWeight: "700", color: "#fff" }}>
                  Record New Custody Handoff or Forensics Procedure
                </div>

                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px" }}>
                  <div>
                    <label style={{ fontSize: "0.75rem", color: "var(--text-muted)", display: "block", marginBottom: "4px" }}>
                      Event Title / Step Name *
                    </label>
                    <input
                      type="text"
                      placeholder="e.g. Evidence Locker Transfer, Court Exhibit Deposit"
                      value={newStepName}
                      onChange={(e) => setNewStepName(e.target.value)}
                      required
                      style={{
                        width: "100%",
                        background: "#0c1220",
                        border: "1px solid var(--border-subtle)",
                        borderRadius: "4px",
                        padding: "8px 10px",
                        color: "#fff",
                        fontSize: "0.8rem",
                        outline: "none"
                      }}
                    />
                  </div>

                  <div>
                    <label style={{ fontSize: "0.75rem", color: "var(--text-muted)", display: "block", marginBottom: "4px" }}>
                      Custodian / Officer *
                    </label>
                    <input
                      type="text"
                      placeholder="e.g. Officer Badge # / Custodian ID"
                      value={newStepActor}
                      onChange={(e) => setNewStepActor(e.target.value)}
                      style={{
                        width: "100%",
                        background: "#0c1220",
                        border: "1px solid var(--border-subtle)",
                        borderRadius: "4px",
                        padding: "8px 10px",
                        color: "#fff",
                        fontSize: "0.8rem",
                        outline: "none"
                      }}
                    />
                  </div>
                </div>

                <div>
                  <label style={{ fontSize: "0.75rem", color: "var(--text-muted)", display: "block", marginBottom: "4px" }}>
                    Location / Secure Facility
                  </label>
                  <input
                    type="text"
                    placeholder="e.g. Central Forensics Vault - Station 4"
                    value={newStepLocation}
                    onChange={(e) => setNewStepLocation(e.target.value)}
                    style={{
                      width: "100%",
                      background: "#0c1220",
                      border: "1px solid var(--border-subtle)",
                      borderRadius: "4px",
                      padding: "8px 10px",
                      color: "#fff",
                      fontSize: "0.8rem",
                      outline: "none"
                    }}
                  />
                </div>

                <div>
                  <label style={{ fontSize: "0.75rem", color: "var(--text-muted)", display: "block", marginBottom: "4px" }}>
                    Detailed Custody Notes *
                  </label>
                  <textarea
                    rows={2}
                    placeholder="Procedural description of evidence handling, tamper seal verification, storage conditions..."
                    value={newStepDescription}
                    onChange={(e) => setNewStepDescription(e.target.value)}
                    required
                    style={{
                      width: "100%",
                      background: "#0c1220",
                      border: "1px solid var(--border-subtle)",
                      borderRadius: "4px",
                      padding: "8px 10px",
                      color: "#fff",
                      fontSize: "0.8rem",
                      outline: "none",
                      resize: "vertical"
                    }}
                  />
                </div>

                <div style={{ display: "flex", justifyContent: "flex-end", gap: "8px" }}>
                  <button
                    type="button"
                    onClick={() => setShowAddStepForm(false)}
                    className="cyber-btn cyber-btn-outline"
                    style={{ fontSize: "0.75rem" }}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={isSubmittingStep}
                    className="cyber-btn cyber-btn-primary"
                    style={{ fontSize: "0.75rem" }}
                  >
                    {isSubmittingStep ? "Sealing Step..." : "Commit Custody Step"}
                  </button>
                </div>
              </form>
            )}

            {/* Visual Timeline Nodes */}
            <div className="timeline-track">
              {record.custodyTimeline && record.custodyTimeline.map((step, idx) => {
                const isTamper = step.stepName.toLowerCase().includes("tamper");
                const isVerified = step.stepName.toLowerCase().includes("verified");

                return (
                  <div key={idx} className="timeline-node">
                    <div className={`timeline-dot ${isTamper ? "danger" : isVerified ? "verified" : ""}`} />
                    <div style={{
                      background: isTamper ? "rgba(255, 51, 102, 0.08)" : "rgba(6, 9, 17, 0.6)",
                      border: isTamper ? "1px solid rgba(255, 51, 102, 0.3)" : "1px solid rgba(255, 255, 255, 0.04)",
                      borderRadius: "var(--radius-sm)",
                      padding: "12px 16px"
                    }}>
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "6px" }}>
                        <span style={{
                          fontWeight: "700",
                          fontSize: "0.85rem",
                          color: isTamper ? "var(--crimson-tampered)" : isVerified ? "var(--emerald-verified)" : "#fff"
                        }}>
                          {step.stepName}
                        </span>
                        <span style={{ fontSize: "0.7rem", color: "var(--text-dim)", fontFamily: "var(--font-mono)" }}>
                          {formatDate(step.timestamp)}
                        </span>
                      </div>

                      <p style={{ fontSize: "0.8rem", color: "var(--text-muted)", marginTop: "6px", lineHeight: "1.4" }}>
                        {step.description}
                      </p>

                      <div style={{
                        display: "flex",
                        alignItems: "center",
                        gap: "12px",
                        marginTop: "8px",
                        fontSize: "0.72rem",
                        color: "var(--text-dim)",
                        flexWrap: "wrap"
                      }}>
                        <span>Actor: <strong style={{ color: "var(--text-muted)" }}>{step.actor}</strong></span>
                        <span>Location: <strong style={{ color: "var(--text-muted)" }}>{step.location}</strong></span>
                        {step.stepHash && (
                          <span style={{ fontFamily: "var(--font-mono)" }}>
                            Hash: {step.stepHash.slice(0, 10)}...
                          </span>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* SECTION 3b: RANSOMWARE DETECTION ANALYSIS */}
          {record.analysisReport && (() => {
            const report = record.analysisReport;
            const classification = report.final_classification || "INCONCLUSIVE";
            const isRansomware = classification === "RANSOMWARE DETECTED";
            const isSuspicious = classification === "SUSPICIOUS";
            const isClear = classification === "NO KNOWN RANSOMWARE INDICATORS DETECTED";

            const statusColor = isRansomware
              ? "var(--crimson-tampered)"
              : isSuspicious
              ? "var(--amber-pending)"
              : isClear
              ? "var(--emerald-verified)"
              : "var(--text-muted)";

            const statusBg = isRansomware
              ? "rgba(255, 51, 102, 0.1)"
              : isSuspicious
              ? "rgba(255, 184, 0, 0.08)"
              : isClear
              ? "rgba(0, 255, 157, 0.08)"
              : "rgba(255,255,255,0.03)";

            const StatusIcon = isRansomware ? ShieldAlert : isSuspicious ? AlertTriangle : isClear ? ShieldCheck : ShieldOff;

            const yara = report.yara_results || {};
            const ml = report.ml_classification || {};
            const entropy = report.entropy_analysis || {};
            const fileId = report.file_identification || {};
            const structural = report.structural_analysis || {};
            const threatIntel = report.threat_intelligence || {};

            return (
              <div className="cyber-card" style={{ padding: "18px 20px", borderColor: isRansomware ? "rgba(255,51,102,0.35)" : isSuspicious ? "rgba(255,184,0,0.25)" : "var(--border-subtle)" }}>
                <div style={{
                  fontSize: "0.8rem",
                  fontWeight: "700",
                  color: statusColor,
                  textTransform: "uppercase",
                  letterSpacing: "0.05em",
                  marginBottom: "14px",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between"
                }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <FileSearch size={15} />
                    Ransomware Detection Analysis
                    <span style={{ fontSize: "0.6rem", color: "var(--text-dim)", background: "rgba(255,255,255,0.05)", padding: "2px 7px", borderRadius: "var(--radius-full)", fontFamily: "var(--font-mono)", textTransform: "none" }}>
                      {report.scanner_version || "AegisGuard v2.4-ML"}
                    </span>
                  </div>
                  <span style={{
                    fontSize: "0.7rem",
                    fontWeight: "800",
                    color: statusColor,
                    background: statusBg,
                    border: `1px solid ${statusColor}`,
                    padding: "4px 10px",
                    borderRadius: "var(--radius-full)",
                    display: "flex",
                    alignItems: "center",
                    gap: "5px",
                    textTransform: "uppercase"
                  }}>
                    <StatusIcon size={12} />
                    {classification}
                  </span>
                </div>

                {/* Explanation */}
                <div style={{
                  background: statusBg,
                  border: `1px solid ${statusColor}`,
                  borderRadius: "var(--radius-sm)",
                  padding: "12px 14px",
                  display: "flex",
                  alignItems: "flex-start",
                  gap: "10px",
                  marginBottom: "14px",
                  fontSize: "0.78rem"
                }}>
                  <StatusIcon size={18} color={statusColor} style={{ flexShrink: 0, marginTop: "1px" }} />
                  <div style={{ color: "var(--text-muted)", lineHeight: "1.5" }}>{report.explanation}</div>
                </div>

                {/* Metrics Grid */}
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", gap: "10px", marginBottom: "14px" }}>
                  <div style={{ background: "rgba(6,9,17,0.7)", border: "1px solid rgba(255,255,255,0.06)", borderRadius: "6px", padding: "10px 12px" }}>
                    <div style={{ fontSize: "0.65rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700", marginBottom: "3px" }}>File Type</div>
                    <div style={{ fontSize: "0.78rem", fontWeight: "700", color: "#fff" }}>{report.actual_file_type || "Unknown"}</div>
                    {fileId.mime_type && <div style={{ fontSize: "0.62rem", color: "var(--text-dim)", fontFamily: "var(--font-mono)", marginTop: "2px" }}>{fileId.mime_type}</div>}
                  </div>

                  <div style={{ background: "rgba(6,9,17,0.7)", border: "1px solid rgba(255,255,255,0.06)", borderRadius: "6px", padding: "10px 12px" }}>
                    <div style={{ fontSize: "0.65rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700", marginBottom: "3px" }}>Shannon Entropy</div>
                    <div style={{ fontSize: "0.9rem", fontWeight: "800", fontFamily: "var(--font-mono)", color: entropy.overall_entropy >= 7.3 ? "var(--crimson-tampered)" : entropy.overall_entropy >= 6.8 ? "var(--amber-pending)" : "var(--emerald-verified)" }}>
                      {entropy.overall_entropy !== undefined ? `${entropy.overall_entropy.toFixed(2)}/8.00` : "—"}
                    </div>
                  </div>

                  <div style={{ background: "rgba(6,9,17,0.7)", border: `1px solid ${yara.matches_count > 0 ? "rgba(255,51,102,0.3)" : "rgba(255,255,255,0.06)"}`, borderRadius: "6px", padding: "10px 12px" }}>
                    <div style={{ fontSize: "0.65rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700", marginBottom: "3px" }}>YARA Hits</div>
                    <div style={{ fontSize: "0.9rem", fontWeight: "800", fontFamily: "var(--font-mono)", color: yara.matches_count > 0 ? "var(--crimson-tampered)" : "var(--emerald-verified)" }}>
                      {yara.matches_count !== undefined ? yara.matches_count : "—"}
                    </div>
                    <div style={{ fontSize: "0.62rem", color: "var(--text-dim)", marginTop: "2px" }}>{yara.engine_status || "—"}</div>
                  </div>

                  <div style={{ background: "rgba(6,9,17,0.7)", border: `1px solid ${ml.confidence_score >= 75 ? "rgba(255,51,102,0.3)" : ml.confidence_score >= 50 ? "rgba(255,184,0,0.3)" : "rgba(255,255,255,0.06)"}`, borderRadius: "6px", padding: "10px 12px" }}>
                    <div style={{ fontSize: "0.65rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700", marginBottom: "3px" }}>ML Confidence</div>
                    <div style={{ fontSize: "0.9rem", fontWeight: "800", fontFamily: "var(--font-mono)", color: ml.confidence_score >= 75 ? "var(--crimson-tampered)" : ml.confidence_score >= 50 ? "var(--amber-pending)" : "var(--emerald-verified)" }}>
                      {ml.confidence_score !== undefined ? `${ml.confidence_score}%` : "—"}
                    </div>
                    <div style={{ fontSize: "0.62rem", color: "var(--text-dim)", marginTop: "2px" }}>{ml.classification || "—"}</div>
                  </div>

                  <div style={{ background: "rgba(6,9,17,0.7)", border: `1px solid ${threatIntel.match_found ? "rgba(255,51,102,0.4)" : "rgba(255,255,255,0.06)"}`, borderRadius: "6px", padding: "10px 12px" }}>
                    <div style={{ fontSize: "0.65rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700", marginBottom: "3px" }}>Threat Intel</div>
                    <div style={{ fontSize: "0.78rem", fontWeight: "800", color: threatIntel.match_found ? "var(--crimson-tampered)" : "var(--emerald-verified)" }}>
                      {threatIntel.match_found ? "⚠ IOC MATCH" : "✓ No Match"}
                    </div>
                    {threatIntel.malware_family && <div style={{ fontSize: "0.62rem", color: "var(--crimson-tampered)", fontWeight: "700", marginTop: "2px" }}>{threatIntel.malware_family}</div>}
                  </div>
                </div>

                {/* Extension Mismatch */}
                {fileId.extension_mismatch && (
                  <div style={{ background: "rgba(255,51,102,0.08)", border: "1px solid rgba(255,51,102,0.3)", borderRadius: "6px", padding: "8px 12px", display: "flex", alignItems: "center", gap: "8px", marginBottom: "10px", fontSize: "0.75rem" }}>
                    <AlertTriangle size={14} color="var(--crimson-tampered)" style={{ flexShrink: 0 }} />
                    <div>
                      <strong style={{ color: "var(--crimson-tampered)" }}>Extension Mismatch:</strong>{" "}
                      <span style={{ color: "var(--text-muted)" }}>{fileId.mismatch_details}</span>
                    </div>
                  </div>
                )}

                {/* YARA Matches */}
                {yara.matches && yara.matches.length > 0 && (
                  <div style={{ marginBottom: "10px" }}>
                    <div style={{ fontSize: "0.7rem", color: "var(--crimson-tampered)", fontWeight: "700", textTransform: "uppercase", letterSpacing: "0.04em", marginBottom: "6px", display: "flex", alignItems: "center", gap: "5px" }}>
                      <Terminal size={12} /> YARA Rule Matches ({yara.matches.length})
                    </div>
                    {yara.matches.map((match, idx) => (
                      <div key={idx} style={{ background: "rgba(255,51,102,0.05)", border: "1px solid rgba(255,51,102,0.15)", borderRadius: "6px", padding: "8px 12px", marginBottom: "4px" }}>
                        <div style={{ fontSize: "0.75rem", fontWeight: "700", fontFamily: "var(--font-mono)", color: "var(--crimson-tampered)" }}>{match.rule_name}</div>
                        <div style={{ fontSize: "0.7rem", color: "var(--text-muted)", marginTop: "2px" }}>{match.description}</div>
                        <div style={{ fontSize: "0.65rem", color: "var(--text-dim)", marginTop: "2px" }}>
                          Severity: <strong style={{ color: "var(--amber-pending)" }}>{match.severity}</strong>
                          {match.threat_category && <> · {match.threat_category}</>}
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {/* Structural Anomalies */}
                {((structural.structural_anomalies?.length > 0) || (structural.suspicious_patterns_found?.length > 0)) && (
                  <div style={{ marginBottom: "10px" }}>
                    <div style={{ fontSize: "0.7rem", color: "var(--amber-pending)", fontWeight: "700", textTransform: "uppercase", letterSpacing: "0.04em", marginBottom: "6px", display: "flex", alignItems: "center", gap: "5px" }}>
                      <Activity size={12} /> Behavioral Anomalies
                    </div>
                    {[...(structural.structural_anomalies || []), ...(structural.suspicious_patterns_found || [])].map((a, idx) => (
                      <div key={idx} style={{ fontSize: "0.72rem", color: "var(--text-muted)", display: "flex", alignItems: "flex-start", gap: "6px", padding: "2px 0" }}>
                        <span style={{ color: "var(--amber-pending)", flexShrink: 0 }}>›</span> {a}
                      </div>
                    ))}
                  </div>
                )}

                {/* Detection Methods */}
                {report.detection_methods_performed && (
                  <div style={{ display: "flex", flexWrap: "wrap", gap: "5px", marginTop: "6px" }}>
                    {report.detection_methods_performed.map((m, idx) => (
                      <span key={idx} style={{ fontSize: "0.6rem", color: "var(--cyan-primary)", background: "rgba(0,240,255,0.07)", border: "1px solid rgba(0,240,255,0.18)", padding: "2px 7px", borderRadius: "var(--radius-full)", fontFamily: "var(--font-mono)" }}>
                        {m}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            );
          })()}

          {/* SECTION 4: INTERACTIVE INTEGRITY VERIFICATION SANDBOX */}
          <div className="cyber-card" style={{ padding: "18px 20px" }}>
            <div style={{
              fontSize: "0.8rem",
              fontWeight: "700",
              color: "var(--cyan-primary)",
              textTransform: "uppercase",
              letterSpacing: "0.05em",
              marginBottom: "12px",
              display: "flex",
              alignItems: "center",
              gap: "8px"
            }}>
              <ShieldCheck size={15} />
              Cryptographic Integrity Audit & Verification Sandbox
            </div>

            <p style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginBottom: "14px" }}>
              Test an evidence file pre-image or candidate hash against the immutable on-chain commitment. 
              The browser hashes files locally using WebCrypto — payload is never transmitted.
            </p>

            <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              {/* File Drop / Select Area */}
              <div style={{
                border: "2px dashed var(--border-subtle)",
                borderRadius: "var(--radius-sm)",
                padding: "16px",
                textAlign: "center",
                background: "rgba(6, 9, 17, 0.4)",
                cursor: "pointer"
              }}>
                <input
                  type="file"
                  id="evidenceTestFileInput"
                  onChange={handleFileDrop}
                  style={{ display: "none" }}
                />
                <label htmlFor="evidenceTestFileInput" style={{ cursor: "pointer" }}>
                  <div style={{ color: "var(--cyan-primary)", marginBottom: "4px" }}>
                    <FileCode size={24} style={{ margin: "0 auto" }} />
                  </div>
                  <div style={{ fontSize: "0.8rem", color: "#fff", fontWeight: "600" }}>
                    {isHashingFile ? "Calculating SHA-256 in browser enclave..." : testFileName ? `Loaded: ${testFileName}` : "Click to select sample file for local hash audit"}
                  </div>
                  <div style={{ fontSize: "0.7rem", color: "var(--text-dim)", marginTop: "2px" }}>
                    Calculates SHA-256 pre-image on client side
                  </div>
                </label>
              </div>

              {/* Hash Input Field */}
              <div style={{ display: "flex", gap: "8px" }}>
                <input
                  type="text"
                  placeholder="Or paste candidate 0x... pre-image hash to test against commitment"
                  value={testHashInput}
                  onChange={(e) => setTestHashInput(e.target.value)}
                  style={{
                    flex: 1,
                    background: "rgba(6, 9, 17, 0.8)",
                    border: "1px solid var(--border-subtle)",
                    borderRadius: "var(--radius-sm)",
                    padding: "9px 12px",
                    color: "#fff",
                    fontSize: "0.8rem",
                    fontFamily: "var(--font-mono)",
                    outline: "none"
                  }}
                />
                <button
                  type="button"
                  onClick={() => setTestHashInput(record.hashCommitment)}
                  className="cyber-btn cyber-btn-outline"
                  style={{ fontSize: "0.75rem", whiteSpace: "nowrap" }}
                >
                  Load Matching Hash
                </button>
                <button
                  type="button"
                  onClick={() => setTestHashInput("0xdeadbeef" + record.hashCommitment.slice(10))}
                  className="cyber-btn cyber-btn-outline"
                  style={{ fontSize: "0.75rem", whiteSpace: "nowrap", color: "var(--crimson-tampered)" }}
                >
                  Simulate Tamper
                </button>
              </div>

              {/* Run Verification Button */}
              <button
                onClick={handleRunVerification}
                disabled={!testHashInput}
                className="cyber-btn cyber-btn-emerald"
                style={{ width: "100%", padding: "10px", marginTop: "4px" }}
              >
                <ShieldCheck size={16} />
                <span>Execute Cryptographic Audit Against Block #{record.blockNumber}</span>
              </button>

              {/* Verification Error Banner */}
              {verificationError && (
                <div style={{
                  padding: "12px 14px",
                  borderRadius: "var(--radius-sm)",
                  marginTop: "8px",
                  background: "rgba(255, 184, 0, 0.12)",
                  border: "1px solid var(--amber-pending)",
                  display: "flex",
                  alignItems: "center",
                  gap: "10px",
                  fontSize: "0.78rem",
                  color: "var(--amber-pending)"
                }}>
                  <AlertCircle size={18} />
                  <span>{verificationError}</span>
                </div>
              )}

              {/* Verification Feedback Banner */}
              {verificationResult && (
                <div style={{
                  padding: "14px",
                  borderRadius: "var(--radius-sm)",
                  marginTop: "8px",
                  background: verificationResult.isMatch ? "rgba(0, 255, 157, 0.12)" : "rgba(255, 51, 102, 0.15)",
                  border: `1px solid ${verificationResult.isMatch ? "var(--emerald-verified)" : "var(--crimson-tampered)"}`,
                  display: "flex",
                  alignItems: "center",
                  gap: "12px"
                }}>
                  {verificationResult.isMatch ? (
                    <ShieldCheck size={24} color="var(--emerald-verified)" />
                  ) : (
                    <AlertOctagon size={24} color="var(--crimson-tampered)" />
                  )}
                  <div>
                    <div style={{
                      fontWeight: "700",
                      fontSize: "0.85rem",
                      color: verificationResult.isMatch ? "var(--emerald-verified)" : "var(--crimson-tampered)"
                    }}>
                      {verificationResult.isMatch
                        ? "INTEGRITY CONFIRMED: Exact SHA-256 Match with Ethereum Sepolia"
                        : verificationResult.status === "UNVERIFIED_NO_HASH"
                        ? "HASH REQUIRED: Enter or load a file hash to verify"
                        : "CRITICAL ALERT: SHA-256 MISMATCH DETECTED - EVIDENCE TAMPERED!"}
                    </div>
                    <div style={{ fontSize: "0.75rem", color: "var(--text-muted)", marginTop: "2px" }}>
                      {verificationResult.reason ||
                        (verificationResult.isMatch
                          ? "The submitted file SHA-256 matches the immutable smart contract record on Ethereum Sepolia."
                          : "The submitted hash does not match the Ethereum Sepolia contract record.")}
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Modal Footer */}
        <div style={{
          padding: "16px 24px",
          borderTop: "1px solid var(--border-subtle)",
          background: "rgba(10, 15, 29, 0.95)",
          display: "flex",
          justifyContent: "flex-end"
        }}>
          <button
            onClick={onClose}
            className="cyber-btn cyber-btn-outline"
            style={{ fontSize: "0.8rem" }}
          >
            Close Dossier
          </button>
        </div>
      </div>
    </div>
  );
}
