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
  refreshConnectedWalletState,
  switchToSepoliaNetwork,
  getMetaMaskProvider,
  formatBlockchainError,
  CONTRACT_ADDRESS,
  EXPECTED_WALLET_ADDRESS,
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

  // Web3 / MetaMask state (never seeded from localStorage)
  const [walletAccount, setWalletAccount] = useState(null);
  const [walletSigner, setWalletSigner] = useState(null);
  const [walletBalance, setWalletBalance] = useState("0.0000");
  const [chainId, setChainId] = useState(null);
  const [networkName, setNetworkName] = useState("Not Connected");
  const [isSepolia, setIsSepolia] = useState(false);
  const [contractAccessible, setContractAccessible] = useState(false);
  const [contractStatus, setContractStatus] = useState("Not checked");
  const [isConnectingWallet, setIsConnectingWallet] = useState(false);

  const applyWalletState = (state) => {
    if (!state) {
      setWalletAccount(null);
      setWalletSigner(null);
      setWalletBalance("0.0000");
      setChainId(null);
      setNetworkName("Not Connected");
      setIsSepolia(false);
      setContractAccessible(false);
      setContractStatus("Wallet disconnected");
      return;
    }
    setWalletAccount(state.address);
    setWalletSigner(state.signer);
    setWalletBalance(state.balance);
    setChainId(state.chainId);
    setNetworkName(state.networkName);
    setIsSepolia(state.isSepolia);
    setContractAccessible(state.contractAccessible);
    setContractStatus(state.contractStatus);
  };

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

    // Auto-listen to MetaMask account & network changes without hard-reloading
    const ethereum = getMetaMaskProvider();
    const handleAccountsChanged = async (accounts) => {
      if (accounts && accounts.length > 0) {
        try {
          const state = await refreshConnectedWalletState();
          applyWalletState(state);
          if (state) {
            if (!state.isExpectedWallet) {
              showToast(`Connected wallet ${state.address} does not match the authorized account ${EXPECTED_WALLET_ADDRESS}. Select the authorized account in MetaMask.`, "error");
            } else {
              showToast(`Account switched: ${state.address.slice(0, 6)}...${state.address.slice(-4)}`, "info");
            }
          }
        } catch (err) {
          applyWalletState(null);
          showToast(formatBlockchainError(err), "error");
        }
      } else {
        applyWalletState(null);
        showToast("MetaMask account disconnected.", "info");
      }
    };
    const handleChainChanged = async () => {
      try {
        const state = await refreshConnectedWalletState();
        applyWalletState(state);
        if (state && !state.isSepolia) {
          showToast(`Wrong network (${state.networkName}). Please switch to Ethereum Sepolia (Chain ID: 11155111).`, "error");
        } else if (state && state.isSepolia) {
          showToast("Connected to Ethereum Sepolia (Chain ID: 11155111).", "success");
        }
      } catch (err) {
        showToast(formatBlockchainError(err), "error");
      }
    };

    if (ethereum && ethereum.on) {
      ethereum.on("accountsChanged", handleAccountsChanged);
      ethereum.on("chainChanged", handleChainChanged);
    }

    // Periodic block increment ticker to simulate live blockchain
    const interval = setInterval(() => {
      setBlockNumber((prev) => prev + 1);
    }, 15000);

    return () => {
      clearInterval(interval);
      if (typeof unsubscribeAuth === "function") unsubscribeAuth();
      if (ethereum && ethereum.removeListener) {
        ethereum.removeListener("accountsChanged", handleAccountsChanged);
        ethereum.removeListener("chainChanged", handleChainChanged);
      }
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
      applyWalletState(res);
      setIsConnectingWallet(false);
      if (!res.isExpectedWallet) {
        showToast(`Connected wallet ${res.address} does not match the authorized account ${EXPECTED_WALLET_ADDRESS}. Select the authorized account in MetaMask before registering evidence.`, "error");
      } else if (!res.isSepolia) {
        showToast(
          `Connected on ${res.networkName}. Switch to Ethereum Sepolia (Chain ID: 11155111) to sign transactions.`,
          "error"
        );
      } else if (!res.contractAccessible) {
        showToast(`Connected, but contract check failed: ${res.contractStatus}`, "error");
      } else {
        showToast(
          `MetaMask Connected on Sepolia: ${res.address.slice(0, 6)}...${res.address.slice(-4)}`,
          "success"
        );
      }
    } catch (err) {
      console.error("Wallet connection failed:", err);
      setIsConnectingWallet(false);
      showToast(formatBlockchainError(err), "error");
    }
  };

  const handleSwitchToSepolia = async () => {
    try {
      await switchToSepoliaNetwork();
      const state = await refreshConnectedWalletState();
      applyWalletState(state);
      showToast("Switched to Ethereum Sepolia Testnet (Chain ID: 11155111).", "success");
    } catch (err) {
      showToast(formatBlockchainError(err), "error");
    }
  };

  const handleDisconnectWallet = () => {
    applyWalletState(null);
    showToast("Wallet disconnected from dashboard.", "info");
  };

  // Register new evidence
  const handleRegisterEvidence = async (params) => {
    const newRecord = await registerNewEvidence({
      ...params,
      currentBlockNumber: blockNumber
    });
    setRecords((prev) => [newRecord, ...prev.filter((r) => r.id !== newRecord.id)]);
    showToast(`Evidence for Case ${newRecord.caseId} sealed on Ethereum Sepolia Block #${newRecord.blockNumber}!`, "success");
    return newRecord;
  };

  // Verify evidence hash directly against Ethereum Sepolia smart contract
  const handleVerifyHash = async (evidenceId, submittedHash) => {
    const result = await verifyEvidenceHash({
      evidenceId,
      submittedHash,
      auditorBadge: walletAccount
        ? `OFFICER-${walletAccount.slice(2, 6)}`
        : currentUser
        ? currentUser.badgeNumber || currentUser.username
        : "Forensics Audit Oracle"
    });

    const { record, status, reason } = result;

    setRecords((prev) => {
      const exists = prev.some((r) => r.id === record.id || r.evidenceId === record.id);
      return exists
        ? prev.map((r) => (r.id === record.id || r.evidenceId === record.id ? record : r))
        : [record, ...prev];
    });
    if (selectedRecord && (selectedRecord.id === record.id || selectedRecord.evidenceId === record.id)) {
      setSelectedRecord(record);
    }

    if (status === "VERIFIED") {
      showToast("Integrity Verified on Ethereum Sepolia: SHA-256 hash matches on-chain record.", "success");
    } else if (status === "TAMPERED") {
      showToast("CRITICAL TAMPER DETECTED: SHA-256 hash mismatch against Ethereum Sepolia record!", "error");
    } else {
      showToast(reason || "Provide the original file SHA-256 hash to verify integrity.", "info");
    }

    return result;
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
        isSepolia={isSepolia}
        contractAccessible={contractAccessible}
        contractStatus={contractStatus}
        blockNumber={blockNumber}
        onConnectWallet={handleConnectWallet}
        onSwitchToSepolia={handleSwitchToSepolia}
        onDisconnectWallet={handleDisconnectWallet}
        isConnectingWallet={isConnectingWallet}
        currentUser={currentUser}
        onLogout={handleLogout}
      />

      {/* Wrong Network / Contract Accessibility Warning Banner */}
      {walletAccount && (!isSepolia || !contractAccessible) && (
        <div style={{
          maxWidth: "1380px",
          width: "calc(100% - 40px)",
          margin: "12px auto 0",
          background: "rgba(255, 184, 0, 0.12)",
          border: "1px solid var(--amber-pending)",
          borderRadius: "var(--radius-sm)",
          padding: "10px 16px",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: "12px",
          fontSize: "0.82rem",
          color: "#fff"
        }}>
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <ShieldAlert size={16} color="var(--amber-pending)" />
            <span>
              {!isSepolia
                ? `Wrong network detected: ${networkName}. Transactions require Ethereum Sepolia Testnet (Chain ID: 11155111).`
                : `Contract issue (${CONTRACT_ADDRESS}): ${contractStatus}`}
            </span>
          </div>
          {!isSepolia && (
            <button
              type="button"
              onClick={handleSwitchToSepolia}
              className="cyber-btn cyber-btn-primary"
              style={{ fontSize: "0.75rem", padding: "5px 12px" }}
            >
              Switch to Sepolia
            </button>
          )}
        </div>
      )}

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
            <span style={{ fontFamily: "var(--font-mono)", color: isSepolia && contractAccessible ? "var(--emerald-verified)" : "var(--cyan-primary)" }}>
              {walletAccount
                ? `${networkName} (Chain ID: ${chainId})`
                : "Ethereum Sepolia (Chain ID: 11155111)"}
            </span>
          </div>
        </div>
      </footer>
    </div>
  );
}

export default App;
