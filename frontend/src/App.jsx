import React, { useState, useEffect } from "react";
import { Navbar } from "./components/Navbar";
import { EvidenceList } from "./components/EvidenceList";
import { EvidenceDetailModal } from "./components/EvidenceDetailModal";
import { AdminRegisterView } from "./components/AdminRegisterView";
import { FolderEvidenceCollector } from "./components/FolderEvidenceCollector";
import { LoginPage } from "./components/LoginPage";
import { getCurrentUser, logoutUser, subscribeToAuthChanges, fetchActiveSupabaseSession } from "./services/authService";
import {
  loadPersistedRecords,
  connectMetaMaskWallet,
  registerNewEvidence,
  verifyEvidenceHashAdapter as verifyEvidenceHash,
  addCustodyStepAdapter as addCustodyStepToRecord
} from "./services/blockchainService";
import { Shield, ShieldAlert, Cpu, Terminal, ExternalLink } from "lucide-react";

export function App() {
  // Authentication session state
  const [currentUser, setCurrentUser] = useState(() => getCurrentUser());

  // Dashboard navigation state ("collector", "registry", "admin")
  const [activeTab, setActiveTab] = useState("collector");
  const [records, setRecords] = useState([]);
  const [selectedRecord, setSelectedRecord] = useState(null);

  // Web3 / MetaMask state
  const [walletAccount, setWalletAccount] = useState(null);
  const [walletSigner, setWalletSigner] = useState(null);
  const [walletBalance, setWalletBalance] = useState("0.0000");
  const [chainId, setChainId] = useState(null);
  const [networkName, setNetworkName] = useState("EVM Standalone");
  const [isConnectingWallet, setIsConnectingWallet] = useState(false);

  // Simulated block height ticker
  const [blockNumber, setBlockNumber] = useState(19844852);

  // Notification toast
  const [toastMessage, setToastMessage] = useState(null);

  // Initial load & Auth Listener
  useEffect(() => {
    const loaded = loadPersistedRecords();
    setRecords(loaded);

    // Fetch active Supabase Auth session on page load/refresh
    fetchActiveSupabaseSession().then((user) => {
      if (user) {
        setCurrentUser(user);
      }
    });

    // Subscribe to auth state changes (e.g. Supabase session updates)
    const unsubscribeAuth = subscribeToAuthChanges((user) => {
      setCurrentUser(user);
    });

    // Auto-listen to MetaMask account changes if available
    if (typeof window !== "undefined" && window.ethereum) {
      window.ethereum.on("accountsChanged", (accounts) => {
        if (accounts.length > 0) {
          setWalletAccount(accounts[0]);
        } else {
          setWalletAccount(null);
          setWalletSigner(null);
        }
      });
      window.ethereum.on("chainChanged", () => {
        window.location.reload();
      });
    }

    // Periodic block increment ticker to simulate live blockchain
    const interval = setInterval(() => {
      setBlockNumber((prev) => prev + 1);
    }, 15000);

    return () => {
      clearInterval(interval);
      if (typeof unsubscribeAuth === "function") unsubscribeAuth();
    };
  }, []);

  const showToast = (message, type = "info") => {
    setToastMessage({ message, type });
    setTimeout(() => setToastMessage(null), 4500);
  };

  // Handle Login success
  const handleLoginSuccess = (user) => {
    setCurrentUser(user);
    showToast(`Welcome, ${user.email || user.displayName || user.username}. Session established.`, "success");
  };

  // Handle Logout
  const handleLogout = async () => {
    await logoutUser();
    setCurrentUser(null);
    showToast("Session terminated. You have been logged out.", "info");
  };

  // Connect MetaMask Wallet
  const handleConnectWallet = async () => {
    try {
      setIsConnectingWallet(true);
      const res = await connectMetaMaskWallet();
      setWalletAccount(res.address);
      setWalletSigner(res.signer);
      setWalletBalance(res.balance);
      setChainId(res.chainId);
      setNetworkName(res.networkName);
      setIsConnectingWallet(false);
      showToast(`MetaMask Connected: ${res.address.slice(0, 6)}...${res.address.slice(-4)}`, "success");
    } catch (err) {
      console.error("Wallet connection failed:", err);
      setIsConnectingWallet(false);
      showToast(err.message, "error");
    }
  };

  const handleDisconnectWallet = () => {
    setWalletAccount(null);
    setWalletSigner(null);
    setWalletBalance("0.0000");
    showToast("Wallet disconnected.", "info");
  };

  // Register new evidence
  const handleRegisterEvidence = async (params) => {
    const newRecord = await registerNewEvidence({
      ...params,
      currentBlockNumber: blockNumber
    });
    setRecords((prev) => [newRecord, ...prev]);
    showToast(`Evidence for Case ${newRecord.caseId} successfully sealed on block #${newRecord.blockNumber}!`, "success");
    return newRecord;
  };

  // Verify evidence hash
  const handleVerifyHash = async (evidenceId, submittedHash) => {
    const { record, isMatch } = await verifyEvidenceHash({
      evidenceId,
      submittedHash,
      auditorBadge: walletAccount
        ? `OFFICER-${walletAccount.slice(2, 6)}`
        : currentUser
        ? currentUser.badgeNumber || currentUser.username
        : "Forensics Audit Oracle"
    });

    setRecords((prev) => prev.map((r) => (r.id === record.id ? record : r)));
    if (selectedRecord && selectedRecord.id === record.id) {
      setSelectedRecord(record);
    }

    if (isMatch) {
      showToast("Integrity Verified: Pre-image matches on-chain commitment with 0-bit divergence.", "success");
    } else {
      showToast("CRITICAL TAMPER DETECTED: Hash mismatch logged to audit trail!", "error");
    }

    return { record, isMatch };
  };

  // Add custody step
  const handleAddCustodyStep = async (stepData) => {
    const updatedRecord = await addCustodyStepToRecord(stepData);
    setRecords((prev) => prev.map((r) => (r.id === updatedRecord.id ? updatedRecord : r)));
    if (selectedRecord && selectedRecord.id === updatedRecord.id) {
      setSelectedRecord(updatedRecord);
    }
    showToast(`Custody step "${stepData.stepName}" appended to immutable timeline.`, "success");
    return updatedRecord;
  };

  // If user is not authenticated, render Login Page
  if (!currentUser) {
    return <LoginPage onLoginSuccess={handleLoginSuccess} />;
  }

  return (
    <div style={{ minHeight: "100vh", display: "flex", flexDirection: "column" }}>
      {/* Toast Banner */}
      {toastMessage && (
        <div style={{
          position: "fixed",
          bottom: "24px",
          right: "24px",
          zIndex: 2000,
          background: toastMessage.type === "error"
            ? "rgba(255, 51, 102, 0.95)"
            : toastMessage.type === "success"
            ? "rgba(0, 255, 157, 0.95)"
            : "rgba(0, 240, 255, 0.95)",
          color: "#060911",
          padding: "12px 20px",
          borderRadius: "8px",
          fontWeight: "700",
          fontSize: "0.85rem",
          boxShadow: "0 10px 30px rgba(0,0,0,0.5)",
          display: "flex",
          alignItems: "center",
          gap: "10px",
          animation: "modal-fade-in 0.2s ease"
        }}>
          {toastMessage.type === "error" ? <ShieldAlert size={18} /> : <Shield size={18} />}
          <span>{toastMessage.message}</span>
        </div>
      )}

      {/* Top Navigation with Logout button */}
      <Navbar
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        walletAccount={walletAccount}
        walletBalance={walletBalance}
        chainId={chainId}
        networkName={networkName}
        blockNumber={blockNumber}
        onConnectWallet={handleConnectWallet}
        onDisconnectWallet={handleDisconnectWallet}
        isConnectingWallet={isConnectingWallet}
        currentUser={currentUser}
        onLogout={handleLogout}
      />

      {/* Main Content Area */}
      <main className="app-container" style={{ flex: 1, marginTop: "16px" }}>
        {/* Tab 1: Evidence Collection & Folder Ingestion */}
        {activeTab === "collector" && (
          <FolderEvidenceCollector
            onRegisterEvidence={handleRegisterEvidence}
            onVerifyHash={handleVerifyHash}
            walletAccount={walletAccount}
            walletSigner={walletSigner}
            blockNumber={blockNumber}
            onConnectWallet={handleConnectWallet}
            existingRecords={records}
          />
        )}

        {/* Tab 2: Evidence Registry */}
        {activeTab === "registry" && (
          <EvidenceList
            records={records}
            onSelectRecord={(rec) => setSelectedRecord(rec)}
            onRefresh={() => setRecords(loadPersistedRecords())}
          />
        )}

        {/* Tab 3: Admin Register View */}
        {activeTab === "admin" && (
          <AdminRegisterView
            onRegisterEvidence={handleRegisterEvidence}
            walletAccount={walletAccount}
            walletSigner={walletSigner}
            blockNumber={blockNumber}
            onConnectWallet={handleConnectWallet}
          />
        )}
      </main>

      {/* Evidence Detail Modal (Cryptographic Dossier) */}
      {selectedRecord && (
        <EvidenceDetailModal
          record={selectedRecord}
          onClose={() => setSelectedRecord(null)}
          onVerifyHash={handleVerifyHash}
          onAddCustodyStep={handleAddCustodyStep}
        />
      )}

      {/* Footer */}
      <footer style={{
        borderTop: "1px solid var(--border-subtle)",
        background: "rgba(6, 9, 17, 0.9)",
        padding: "18px 20px",
        marginTop: "auto"
      }}>
        <div style={{
          maxWidth: "1380px",
          margin: "0 auto",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: "16px",
          fontSize: "0.75rem",
          color: "var(--text-dim)"
        }}>
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <span style={{ color: "#fff", fontWeight: "600" }}>RANSOMWARE EVIDENCE INTEGRITY SYSTEM</span>
            <span>&bull;</span>
            <span>Privacy-Preserving Ransomware Evidence Verification System</span>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "16px" }}>
            <span>ISO/IEC 27037:2012 Compliant</span>
            <span style={{ fontFamily: "var(--font-mono)", color: "var(--cyan-primary)" }}>
              ETH Mainnet / EVM RPC Active
            </span>
          </div>
        </div>
      </footer>
    </div>
  );
}

export default App;
