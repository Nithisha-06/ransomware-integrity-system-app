import React, { useState } from "react";
import {
  ShieldCheck,
  AlertTriangle,
  Clock,
  Search,
  Filter,
  Copy,
  Check,
  FileCode,
  ArrowUpRight,
  Fingerprint,
  Layers,
  Sparkles,
  ExternalLink
} from "lucide-react";

export function EvidenceList({ records, onSelectRecord, onRefresh }) {
  const [searchTerm, setSearchTerm] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [copiedHash, setCopiedHash] = useState(null);

  // Statistics calculation
  const totalCount = records.length;
  const verifiedCount = records.filter((r) => r.status === 1).length;
  const tamperedCount = records.filter((r) => r.status === 2).length;
  const pendingCount = records.filter((r) => r.status === 0).length;

  // Filter records
  const filteredRecords = records.filter((rec) => {
    const matchesSearch =
      rec.caseId.toLowerCase().includes(searchTerm.toLowerCase()) ||
      rec.evidenceType.toLowerCase().includes(searchTerm.toLowerCase()) ||
      rec.hashCommitment.toLowerCase().includes(searchTerm.toLowerCase()) ||
      (rec.investigatorBadge && rec.investigatorBadge.toLowerCase().includes(searchTerm.toLowerCase()));

    if (statusFilter === "verified") return matchesSearch && rec.status === 1;
    if (statusFilter === "tampered") return matchesSearch && rec.status === 2;
    if (statusFilter === "pending") return matchesSearch && rec.status === 0;
    return matchesSearch;
  });

  const handleCopy = (hash, e) => {
    e.stopPropagation();
    navigator.clipboard.writeText(hash);
    setCopiedHash(hash);
    setTimeout(() => setCopiedHash(null), 2000);
  };

  const getStatusBadge = (status) => {
    switch (status) {
      case 1:
        return (
          <span className="status-pill status-verified">
            <ShieldCheck size={13} />
            <span>Verified</span>
          </span>
        );
      case 2:
        return (
          <span className="status-pill status-tampered">
            <AlertTriangle size={13} />
            <span>Tampered</span>
          </span>
        );
      case 0:
      default:
        return (
          <span className="status-pill status-pending">
            <Clock size={13} />
            <span>Pending</span>
          </span>
        );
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
      minute: "2-digit"
    });
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "24px" }}>
      {/* Top Banner Notice */}
      <div style={{
        background: "linear-gradient(135deg, rgba(0, 240, 255, 0.08), rgba(13, 20, 36, 0.95))",
        border: "1px solid var(--border-highlight)",
        borderRadius: "var(--radius-md)",
        padding: "16px 20px",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        flexWrap: "wrap",
        gap: "12px"
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
          <div style={{
            width: "36px",
            height: "36px",
            borderRadius: "8px",
            background: "rgba(0, 240, 255, 0.15)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            color: "var(--cyan-primary)"
          }}>
            <Fingerprint size={20} />
          </div>
          <div>
            <div style={{ fontSize: "0.95rem", fontWeight: "700", color: "#fff" }}>
              Immutable Evidence Registry & Cryptographic Ledger
            </div>
            <div style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}>
              ISO/IEC 27037 compliant: All pre-image commitments sealed into decentralized EVM state with Zero-Knowledge verification.
            </div>
          </div>
        </div>

        <div style={{
          fontSize: "0.75rem",
          fontFamily: "var(--font-mono)",
          color: "var(--emerald-verified)",
          background: "rgba(0, 255, 157, 0.1)",
          padding: "4px 10px",
          borderRadius: "var(--radius-sm)",
          border: "1px solid rgba(0, 255, 157, 0.25)"
        }}>
          STRICT FORENSIC ZERO-LEAK ACTIVE
        </div>
      </div>

      {/* Metrics Summary Cards */}
      <div style={{
        display: "grid",
        gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))",
        gap: "16px"
      }}>
        {/* Total Records */}
        <div className="cyber-card" style={{ padding: "20px" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "10px" }}>
            <span style={{ fontSize: "0.8rem", color: "var(--text-muted)", fontWeight: "600", textTransform: "uppercase" }}>
              Total Evidence Records
            </span>
            <div style={{ padding: "6px", borderRadius: "6px", background: "rgba(0, 240, 255, 0.1)", color: "var(--cyan-primary)" }}>
              <Layers size={18} />
            </div>
          </div>
          <div style={{ fontSize: "2rem", fontWeight: "800", color: "#fff", fontFamily: "var(--font-mono)" }}>
            {totalCount}
          </div>
          <div style={{ fontSize: "0.75rem", color: "var(--text-dim)", marginTop: "4px" }}>
            Sealed across Ethereum blocks
          </div>
        </div>

        {/* Verified Count */}
        <div className="cyber-card" style={{ padding: "20px", borderColor: "rgba(0, 255, 157, 0.25)" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "10px" }}>
            <span style={{ fontSize: "0.8rem", color: "var(--emerald-verified)", fontWeight: "600", textTransform: "uppercase" }}>
              Integrity Verified
            </span>
            <div style={{ padding: "6px", borderRadius: "6px", background: "rgba(0, 255, 157, 0.15)", color: "var(--emerald-verified)" }}>
              <ShieldCheck size={18} />
            </div>
          </div>
          <div style={{ fontSize: "2rem", fontWeight: "800", color: "var(--emerald-verified)", fontFamily: "var(--font-mono)" }}>
            {verifiedCount}
          </div>
          <div style={{ fontSize: "0.75rem", color: "var(--text-dim)", marginTop: "4px" }}>
            0-bit divergence confirmed
          </div>
        </div>

        {/* Tamper Alerts */}
        <div className="cyber-card" style={{ padding: "20px", borderColor: tamperedCount > 0 ? "rgba(255, 51, 102, 0.4)" : "var(--border-subtle)" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "10px" }}>
            <span style={{ fontSize: "0.8rem", color: "var(--crimson-tampered)", fontWeight: "600", textTransform: "uppercase" }}>
              Tamper Anomalies
            </span>
            <div style={{ padding: "6px", borderRadius: "6px", background: "rgba(255, 51, 102, 0.15)", color: "var(--crimson-tampered)" }}>
              <AlertTriangle size={18} />
            </div>
          </div>
          <div style={{ fontSize: "2rem", fontWeight: "800", color: "var(--crimson-tampered)", fontFamily: "var(--font-mono)" }}>
            {tamperedCount}
          </div>
          <div style={{ fontSize: "0.75rem", color: "var(--text-dim)", marginTop: "4px" }}>
            Hash discrepancy flagged
          </div>
        </div>

        {/* Pending Audit */}
        <div className="cyber-card" style={{ padding: "20px" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "10px" }}>
            <span style={{ fontSize: "0.8rem", color: "var(--amber-pending)", fontWeight: "600", textTransform: "uppercase" }}>
              Pending Verification
            </span>
            <div style={{ padding: "6px", borderRadius: "6px", background: "rgba(255, 184, 0, 0.15)", color: "var(--amber-pending)" }}>
              <Clock size={18} />
            </div>
          </div>
          <div style={{ fontSize: "2rem", fontWeight: "800", color: "var(--amber-pending)", fontFamily: "var(--font-mono)" }}>
            {pendingCount}
          </div>
          <div style={{ fontSize: "0.75rem", color: "var(--text-dim)", marginTop: "4px" }}>
            Awaiting forensic audit
          </div>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="cyber-card" style={{ padding: "16px 20px" }}>
        <div style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: "16px"
        }}>
          {/* Search Input */}
          <div style={{
            position: "relative",
            flex: "1 1 320px",
            display: "flex",
            alignItems: "center"
          }}>
            <Search size={16} color="var(--text-dim)" style={{ position: "absolute", left: "14px" }} />
            <input
              type="text"
              placeholder="Search by Case ID, Hash, Evidence Type, or Investigator..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              style={{
                width: "100%",
                background: "rgba(6, 9, 17, 0.8)",
                border: "1px solid var(--border-subtle)",
                borderRadius: "var(--radius-sm)",
                padding: "10px 14px 10px 38px",
                color: "#fff",
                fontSize: "0.85rem",
                outline: "none"
              }}
            />
          </div>

          {/* Filter Pills */}
          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <button
              onClick={() => setStatusFilter("all")}
              style={{
                padding: "6px 14px",
                borderRadius: "var(--radius-full)",
                fontSize: "0.78rem",
                fontWeight: "600",
                cursor: "pointer",
                border: "1px solid",
                borderColor: statusFilter === "all" ? "var(--cyan-primary)" : "var(--border-subtle)",
                background: statusFilter === "all" ? "rgba(0, 240, 255, 0.15)" : "transparent",
                color: statusFilter === "all" ? "var(--cyan-primary)" : "var(--text-muted)"
              }}
            >
              All Records ({totalCount})
            </button>

            <button
              onClick={() => setStatusFilter("verified")}
              style={{
                padding: "6px 14px",
                borderRadius: "var(--radius-full)",
                fontSize: "0.78rem",
                fontWeight: "600",
                cursor: "pointer",
                border: "1px solid",
                borderColor: statusFilter === "verified" ? "var(--emerald-verified)" : "var(--border-subtle)",
                background: statusFilter === "verified" ? "rgba(0, 255, 157, 0.15)" : "transparent",
                color: statusFilter === "verified" ? "var(--emerald-verified)" : "var(--text-muted)"
              }}
            >
              Verified ({verifiedCount})
            </button>

            <button
              onClick={() => setStatusFilter("tampered")}
              style={{
                padding: "6px 14px",
                borderRadius: "var(--radius-full)",
                fontSize: "0.78rem",
                fontWeight: "600",
                cursor: "pointer",
                border: "1px solid",
                borderColor: statusFilter === "tampered" ? "var(--crimson-tampered)" : "var(--border-subtle)",
                background: statusFilter === "tampered" ? "rgba(255, 51, 102, 0.15)" : "transparent",
                color: statusFilter === "tampered" ? "var(--crimson-tampered)" : "var(--text-muted)"
              }}
            >
              Tampered ({tamperedCount})
            </button>

            <button
              onClick={() => setStatusFilter("pending")}
              style={{
                padding: "6px 14px",
                borderRadius: "var(--radius-full)",
                fontSize: "0.78rem",
                fontWeight: "600",
                cursor: "pointer",
                border: "1px solid",
                borderColor: statusFilter === "pending" ? "var(--amber-pending)" : "var(--border-subtle)",
                background: statusFilter === "pending" ? "rgba(255, 184, 0, 0.15)" : "transparent",
                color: statusFilter === "pending" ? "var(--amber-pending)" : "var(--text-muted)"
              }}
            >
              Pending ({pendingCount})
            </button>
          </div>
        </div>
      </div>

      {/* Evidence Table */}
      <div className="cyber-card" style={{ overflow: "hidden" }}>
        <div style={{ overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", textAlign: "left", fontSize: "0.85rem" }}>
            <thead>
              <tr style={{
                background: "rgba(10, 15, 29, 0.9)",
                borderBottom: "1px solid var(--border-subtle)",
                color: "var(--text-muted)",
                fontSize: "0.75rem",
                textTransform: "uppercase",
                letterSpacing: "0.05em"
              }}>
                <th style={{ padding: "14px 20px" }}>Case ID & Classification</th>
                <th style={{ padding: "14px 20px" }}>Hash Commitment</th>
                <th style={{ padding: "14px 20px" }}>Upload Timestamp</th>
                <th style={{ padding: "14px 20px" }}>Block Number</th>
                <th style={{ padding: "14px 20px" }}>Verification Status</th>
                <th style={{ padding: "14px 20px" }}>ZK-Proof</th>
                <th style={{ padding: "14px 20px", textAlign: "right" }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filteredRecords.length === 0 ? (
                <tr>
                  <td colSpan="7" style={{ padding: "40px", textAlign: "center", color: "var(--text-dim)" }}>
                    No evidence records matching current filter criteria.
                  </td>
                </tr>
              ) : (
                filteredRecords.map((rec) => (
                  <tr
                    key={rec.id}
                    onClick={() => onSelectRecord(rec)}
                    style={{
                      borderBottom: "1px solid rgba(255, 255, 255, 0.04)",
                      cursor: "pointer",
                      transition: "background 0.15s ease"
                    }}
                    onMouseEnter={(e) => (e.currentTarget.style.background = "rgba(0, 240, 255, 0.03)")}
                    onMouseLeave={(e) => (e.currentTarget.style.background = "transparent")}
                  >
                    {/* Case ID and Evidence Type */}
                    <td style={{ padding: "16px 20px" }}>
                      <div style={{ fontWeight: "700", color: "#fff", fontFamily: "var(--font-mono)", fontSize: "0.9rem" }}>
                        {rec.caseId}
                      </div>
                      <div style={{ fontSize: "0.75rem", color: "var(--text-muted)", marginTop: "3px" }}>
                        {rec.evidenceType}
                      </div>
                    </td>

                    {/* Hash Commitment (Truncated with copy) */}
                    <td style={{ padding: "16px 20px" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                        <code style={{
                          fontFamily: "var(--font-mono)",
                          fontSize: "0.8rem",
                          background: "rgba(0, 0, 0, 0.4)",
                          padding: "3px 8px",
                          borderRadius: "4px",
                          border: "1px solid rgba(255, 255, 255, 0.06)",
                          color: "var(--cyan-primary)"
                        }}>
                          {rec.hashCommitment.slice(0, 10)}...{rec.hashCommitment.slice(-8)}
                        </code>
                        <button
                          onClick={(e) => handleCopy(rec.hashCommitment, e)}
                          title="Copy Full Commitment Hash"
                          style={{
                            background: "transparent",
                            border: "none",
                            cursor: "pointer",
                            color: copiedHash === rec.hashCommitment ? "var(--emerald-verified)" : "var(--text-dim)",
                            padding: "2px",
                            display: "flex",
                            alignItems: "center"
                          }}
                        >
                          {copiedHash === rec.hashCommitment ? <Check size={14} /> : <Copy size={14} />}
                        </button>
                      </div>
                    </td>

                    {/* Upload Timestamp */}
                    <td style={{ padding: "16px 20px", color: "var(--text-muted)", whiteSpace: "nowrap" }}>
                      {formatDate(rec.uploadedAt)}
                    </td>

                    {/* Block Number */}
                    <td style={{ padding: "16px 20px" }}>
                      <span style={{
                        fontFamily: "var(--font-mono)",
                        color: "#fff",
                        fontSize: "0.8rem",
                        background: "rgba(255, 255, 255, 0.04)",
                        padding: "3px 8px",
                        borderRadius: "4px"
                      }}>
                        #{rec.blockNumber}
                      </span>
                    </td>

                    {/* Verification Status */}
                    <td style={{ padding: "16px 20px" }}>
                      {getStatusBadge(rec.status)}
                    </td>

                    {/* ZK-Proof Status */}
                    <td style={{ padding: "16px 20px" }}>
                      {rec.zkVerified ? (
                        <span className="status-pill status-zk">
                          <Sparkles size={12} />
                          <span>Groth16 Valid</span>
                        </span>
                      ) : (
                        <span style={{ fontSize: "0.75rem", color: "var(--text-dim)" }}>
                          Unproven
                        </span>
                      )}
                    </td>

                    {/* Action Button */}
                    <td style={{ padding: "16px 20px", textAlign: "right" }}>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectRecord(rec);
                        }}
                        className="cyber-btn cyber-btn-outline"
                        style={{ fontSize: "0.75rem", padding: "6px 12px" }}
                      >
                        <span>Inspect Dossier</span>
                        <ArrowUpRight size={13} />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
