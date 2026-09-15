import React from "react";
import { Shield, Lock, Activity, Wallet, Cpu, ExternalLink, RefreshCw, AlertCircle } from "lucide-react";

export function Navbar({
  activeTab,
  setActiveTab,
  walletAccount,
  walletBalance,
  chainId,
  networkName,
  blockNumber,
  onConnectWallet,
  onDisconnectWallet,
  isConnectingWallet,
  simulationMode,
  setSimulationMode
}) {
  return (
    <header style={{
      borderBottom: "1px solid var(--border-subtle)",
      background: "rgba(6, 9, 17, 0.85)",
      backdropFilter: "blur(20px)",
      position: "sticky",
      top: 0,
      zIndex: 100
    }}>
      <div style={{
        maxWidth: "1380px",
        margin: "0 auto",
        padding: "16px 20px",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        flexWrap: "wrap",
        gap: "16px"
      }}>
        {/* Brand and Logo */}
        <div style={{ display: "flex", alignItems: "center", gap: "14px" }}>
          <div style={{
            width: "42px",
            height: "42px",
            borderRadius: "10px",
            background: "linear-gradient(135deg, rgba(0, 240, 255, 0.2), rgba(139, 92, 246, 0.3))",
            border: "1px solid var(--cyan-primary)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            boxShadow: "0 0 20px var(--cyan-glow)"
          }}>
            <Shield size={22} color="var(--cyan-primary)" />
          </div>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              <span style={{ fontSize: "1.2rem", fontWeight: "800", letterSpacing: "-0.02em", color: "#fff" }}>
                AEGIS<span style={{ color: "var(--cyan-primary)" }}>CHAIN</span>
              </span>
              <span style={{
                fontSize: "0.65rem",
                fontWeight: "700",
                textTransform: "uppercase",
                padding: "2px 6px",
                borderRadius: "4px",
                background: "rgba(0, 240, 255, 0.1)",
                border: "1px solid rgba(0, 240, 255, 0.3)",
                color: "var(--cyan-primary)",
                fontFamily: "var(--font-mono)"
              }}>
                FORENSICS V2.4
              </span>
            </div>
            <div style={{ fontSize: "0.75rem", color: "var(--text-muted)", display: "flex", alignItems: "center", gap: "6px" }}>
              <Lock size={11} color="var(--emerald-verified)" />
              <span>Zero-Knowledge Evidence Integrity & Chain-of-Custody</span>
            </div>
          </div>
        </div>

        {/* Center Tabs Navigation */}
        <nav style={{ display: "flex", alignItems: "center", gap: "6px", background: "rgba(10, 15, 29, 0.8)", padding: "4px", borderRadius: "8px", border: "1px solid var(--border-subtle)" }}>
          <button
            onClick={() => setActiveTab("registry")}
            style={{
              padding: "8px 16px",
              borderRadius: "6px",
              border: "none",
              cursor: "pointer",
              fontSize: "0.85rem",
              fontWeight: "600",
              display: "flex",
              alignItems: "center",
              gap: "8px",
              transition: "all 0.2s",
              background: activeTab === "registry" ? "rgba(0, 240, 255, 0.15)" : "transparent",
              color: activeTab === "registry" ? "var(--cyan-primary)" : "var(--text-muted)",
              borderBottom: activeTab === "registry" ? "2px solid var(--cyan-primary)" : "2px solid transparent"
            }}
          >
            Evidence Registry
          </button>

          <button
            onClick={() => setActiveTab("admin")}
            style={{
              padding: "8px 16px",
              borderRadius: "6px",
              border: "none",
              cursor: "pointer",
              fontSize: "0.85rem",
              fontWeight: "600",
              display: "flex",
              alignItems: "center",
              gap: "8px",
              transition: "all 0.2s",
              background: activeTab === "admin" ? "rgba(0, 240, 255, 0.15)" : "transparent",
              color: activeTab === "admin" ? "var(--cyan-primary)" : "var(--text-muted)",
              borderBottom: activeTab === "admin" ? "2px solid var(--cyan-primary)" : "2px solid transparent"
            }}
          >
            Register Evidence (Admin)
          </button>
        </nav>

        {/* Right Info: Block Ticker & MetaMask Wallet */}
        <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
          {/* Live Block Number Ticker */}
          <div style={{
            display: "flex",
            alignItems: "center",
            gap: "8px",
            background: "rgba(13, 20, 36, 0.8)",
            padding: "6px 12px",
            borderRadius: "var(--radius-sm)",
            border: "1px solid var(--border-subtle)",
            fontSize: "0.75rem",
            fontFamily: "var(--font-mono)"
          }}>
            <span style={{
              width: "7px",
              height: "7px",
              borderRadius: "50%",
              background: "var(--emerald-verified)",
              boxShadow: "0 0 8px var(--emerald-glow)",
              display: "inline-block"
            }} />
            <span style={{ color: "var(--text-dim)" }}>BLOCK:</span>
            <span style={{ color: "#fff", fontWeight: "600" }}>#{blockNumber.toLocaleString()}</span>
          </div>

          {/* MetaMask Wallet Connection Button */}
          {walletAccount ? (
            <div style={{
              display: "flex",
              alignItems: "center",
              gap: "10px",
              background: "linear-gradient(135deg, rgba(0, 255, 157, 0.1), rgba(13, 20, 36, 0.9))",
              border: "1px solid rgba(0, 255, 157, 0.4)",
              padding: "5px 12px",
              borderRadius: "var(--radius-sm)",
              boxShadow: "0 0 15px var(--emerald-glow)"
            }}>
              <div style={{ textAlign: "right" }}>
                <div style={{ fontSize: "0.7rem", color: "var(--text-dim)" }}>
                  {walletBalance} ETH
                </div>
                <div style={{
                  fontSize: "0.8rem",
                  fontFamily: "var(--font-mono)",
                  fontWeight: "600",
                  color: "var(--emerald-verified)"
                }}>
                  {walletAccount.slice(0, 6)}...{walletAccount.slice(-4)}
                </div>
              </div>
              <button
                onClick={onDisconnectWallet}
                title="Disconnect Wallet"
                style={{
                  background: "rgba(255, 255, 255, 0.08)",
                  border: "none",
                  borderRadius: "4px",
                  color: "var(--text-muted)",
                  padding: "4px 8px",
                  fontSize: "0.7rem",
                  cursor: "pointer"
                }}
              >
                Disconnect
              </button>
            </div>
          ) : (
            <button
              onClick={onConnectWallet}
              disabled={isConnectingWallet}
              className="cyber-btn cyber-btn-primary"
              style={{ fontSize: "0.82rem", padding: "7px 14px" }}
            >
              <Wallet size={16} />
              <span>{isConnectingWallet ? "Connecting..." : "Connect MetaMask"}</span>
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
