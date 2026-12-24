import React from "react";
import { Shield, Lock, Activity, Wallet, Cpu, ExternalLink, RefreshCw, AlertCircle, LogOut, FolderOpen, User } from "lucide-react";

export function Navbar({
  activeTab,
  setActiveTab,
  walletAccount,
  walletBalance,
  chainId,
  networkName,
  isSepolia,
  contractAccessible,
  contractStatus,
  blockNumber,
  onConnectWallet,
  onSwitchToSepolia,
  onDisconnectWallet,
  isConnectingWallet,
  currentUser,
  onLogout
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
        padding: "14px 20px",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        flexWrap: "wrap",
        gap: "14px"
      }}>
        {/* Brand and Logo */}
        <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
          <div style={{
            width: "40px",
            height: "40px",
            borderRadius: "10px",
            background: "linear-gradient(135deg, rgba(0, 240, 255, 0.25), rgba(139, 92, 246, 0.35))",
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
              <span style={{ fontSize: "1.15rem", fontWeight: "800", letterSpacing: "-0.02em", color: "#fff" }}>
                RANSOMWARE EVIDENCE VERIFICATION SYSTEM
              </span>
              <span style={{
                fontSize: "0.62rem",
                fontWeight: "700",
                textTransform: "uppercase",
                padding: "2px 6px",
                borderRadius: "4px",
                background: "rgba(0, 240, 255, 0.1)",
                border: "1px solid rgba(0, 240, 255, 0.3)",
                color: "var(--cyan-primary)",
                fontFamily: "var(--font-mono)"
              }}>
                ZK-VERIFY V2.4
              </span>
            </div>
            <div style={{ fontSize: "0.72rem", color: "var(--text-muted)", display: "flex", alignItems: "center", gap: "6px" }}>
              <Lock size={11} color="var(--emerald-verified)" />
              <span>Privacy-Preserving Ransomware Evidence Verification System</span>
            </div>
          </div>
        </div>

        {/* Center Tabs Navigation */}
        <nav style={{
          display: "flex",
          alignItems: "center",
          gap: "4px",
          background: "rgba(10, 15, 29, 0.8)",
          padding: "4px",
          borderRadius: "8px",
          border: "1px solid var(--border-subtle)"
        }}>
          {/* Tab 1: Evidence Collection (Folder Ingestion) */}
          <button
            onClick={() => setActiveTab("collector")}
            id="tabEvidenceCollection"
            style={{
              padding: "7px 14px",
              borderRadius: "6px",
              border: "none",
              cursor: "pointer",
              fontSize: "0.82rem",
              fontWeight: "600",
              display: "flex",
              alignItems: "center",
              gap: "6px",
              transition: "all 0.2s",
              background: activeTab === "collector" ? "rgba(0, 240, 255, 0.15)" : "transparent",
              color: activeTab === "collector" ? "var(--cyan-primary)" : "var(--text-muted)",
              borderBottom: activeTab === "collector" ? "2px solid var(--cyan-primary)" : "2px solid transparent"
            }}
          >
            <FolderOpen size={14} />
            <span>Evidence Collection</span>
          </button>

          {/* Tab 2: Evidence Registry */}
          <button
            onClick={() => setActiveTab("registry")}
            id="tabEvidenceRegistry"
            style={{
              padding: "7px 14px",
              borderRadius: "6px",
              border: "none",
              cursor: "pointer",
              fontSize: "0.82rem",
              fontWeight: "600",
              display: "flex",
              alignItems: "center",
              gap: "6px",
              transition: "all 0.2s",
              background: activeTab === "registry" ? "rgba(0, 240, 255, 0.15)" : "transparent",
              color: activeTab === "registry" ? "var(--cyan-primary)" : "var(--text-muted)",
              borderBottom: activeTab === "registry" ? "2px solid var(--cyan-primary)" : "2px solid transparent"
            }}
          >
            <span>Evidence Registry</span>
          </button>

          {/* Tab 3: Register Evidence (Admin) */}
          <button
            onClick={() => setActiveTab("admin")}
            id="tabAdminRegister"
            style={{
              padding: "7px 14px",
              borderRadius: "6px",
              border: "none",
              cursor: "pointer",
              fontSize: "0.82rem",
              fontWeight: "600",
              display: "flex",
              alignItems: "center",
              gap: "6px",
              transition: "all 0.2s",
              background: activeTab === "admin" ? "rgba(0, 240, 255, 0.15)" : "transparent",
              color: activeTab === "admin" ? "var(--cyan-primary)" : "var(--text-muted)",
              borderBottom: activeTab === "admin" ? "2px solid var(--cyan-primary)" : "2px solid transparent"
            }}
          >
            <span>Register Evidence (Admin)</span>
          </button>
        </nav>

        {/* Right Info: Block Ticker, MetaMask, Officer Profile, & Logout */}
        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          {/* Live Block Number Ticker */}
          <div style={{
            display: "flex",
            alignItems: "center",
            gap: "8px",
            background: "rgba(13, 20, 36, 0.8)",
            padding: "5px 10px",
            borderRadius: "var(--radius-sm)",
            border: "1px solid var(--border-subtle)",
            fontSize: "0.72rem",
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
              gap: "8px",
              background: isSepolia
                ? "linear-gradient(135deg, rgba(0, 255, 157, 0.1), rgba(13, 20, 36, 0.9))"
                : "linear-gradient(135deg, rgba(255, 184, 0, 0.15), rgba(13, 20, 36, 0.9))",
              border: isSepolia ? "1px solid rgba(0, 255, 157, 0.4)" : "1px solid var(--amber-pending)",
              padding: "4px 10px",
              borderRadius: "var(--radius-sm)",
              boxShadow: isSepolia ? "0 0 15px var(--emerald-glow)" : "none"
            }}
            title={contractStatus || (isSepolia ? "Connected to Ethereum Sepolia" : "Wrong network")}
            >
              <div style={{ textAlign: "right" }}>
                <div style={{ fontSize: "0.66rem", color: isSepolia ? "var(--text-dim)" : "var(--amber-pending)" }}>
                  {isSepolia ? `${walletBalance} SEP ETH • ${contractAccessible ? "Contract OK" : "No Contract"}` : `Wrong Network (${chainId})`}
                </div>
                <div style={{
                  fontSize: "0.76rem",
                  fontFamily: "var(--font-mono)",
                  fontWeight: "600",
                  color: isSepolia ? "var(--emerald-verified)" : "var(--amber-pending)"
                }} title={walletAccount} aria-label={`Connected wallet ${walletAccount}`}>
                  {walletAccount.slice(0, 6)}...{walletAccount.slice(-4)}
                </div>
              </div>
              {!isSepolia && onSwitchToSepolia && (
                <button
                  type="button"
                  onClick={onSwitchToSepolia}
                  style={{
                    background: "rgba(255, 184, 0, 0.2)",
                    border: "1px solid var(--amber-pending)",
                    borderRadius: "4px",
                    color: "var(--amber-pending)",
                    padding: "3px 6px",
                    fontSize: "0.68rem",
                    fontWeight: "600",
                    cursor: "pointer"
                  }}
                >
                  Switch
                </button>
              )}
              <button
                onClick={onDisconnectWallet}
                title="Disconnect Wallet"
                style={{
                  background: "rgba(255, 255, 255, 0.08)",
                  border: "none",
                  borderRadius: "4px",
                  color: "var(--text-muted)",
                  padding: "3px 6px",
                  fontSize: "0.68rem",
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
              style={{ fontSize: "0.78rem", padding: "6px 12px" }}
            >
              <Wallet size={14} />
              <span>{isConnectingWallet ? "Connecting..." : "Connect MetaMask"}</span>
            </button>
          )}

          {/* Active Officer Badge */}
          {currentUser && (
            <div style={{
              display: "flex",
              alignItems: "center",
              gap: "6px",
              background: "rgba(255, 255, 255, 0.03)",
              border: "1px solid var(--border-subtle)",
              padding: "4px 8px",
              borderRadius: "var(--radius-sm)",
              fontSize: "0.72rem"
            }}>
              <User size={13} color="var(--cyan-primary)" />
              <span style={{ color: "#fff", fontWeight: "600" }}>{currentUser.email || currentUser.displayName || currentUser.username}</span>
            </div>
          )}

          {/* Logout Button (clearly visible in top-right corner) */}
          <button
            onClick={onLogout}
            id="logoutButton"
            title="Log out of current session"
            className="cyber-btn cyber-btn-danger"
            style={{ fontSize: "0.78rem", padding: "6px 12px" }}
          >
            <LogOut size={14} />
            <span>Logout</span>
          </button>
        </div>
      </div>
    </header>
  );
}
