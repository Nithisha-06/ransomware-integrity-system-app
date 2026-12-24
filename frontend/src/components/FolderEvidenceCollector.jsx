import React, { useState, useRef } from "react";
import {
  FolderOpen,
  Search,
  CloudUpload,
  Cloud,
  FileText,
  Shield,
  ShieldCheck,
  Lock,
  Wallet,
  AlertCircle,
  CheckCircle2,
  Copy,
  Check,
  Layers,
  Sparkles,
  Info,
  Clock,
  Terminal,
  Cpu,
  Activity,
  AlertTriangle,
  ShieldAlert,
  ShieldOff,
  FileSearch
} from "lucide-react";
import { computeClientSHA256, formatBlockchainError, isValidIpfsCid } from "../services/blockchainService";
import { uploadEvidenceToCloud } from "../services/cloudStorageService";

export function FolderEvidenceCollector({
  onRegisterEvidence,
  onVerifyHash,
  walletAccount,
  walletSigner,
  blockNumber,
  onConnectWallet,
  existingRecords = []
}) {
  const folderInputRef = useRef(null);

  // 1. Evidence Collection State
  const [selectedFolderFiles, setSelectedFolderFiles] = useState([]);
  const [folderName, setFolderName] = useState("");
  const [folderRelativePath, setFolderRelativePath] = useState("");
  const [folderSelected, setFolderSelected] = useState(false);

  // 2. Scan State
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [scannedFiles, setScannedFiles] = useState([]);
  const [hasScanned, setHasScanned] = useState(false);

  // 3. Cloud Storage UI State
  const [cloudStatus, setCloudStatus] = useState("Pending Upload");
  const [evidenceIdDisplay, setEvidenceIdDisplay] = useState("Not available");
  const [cloudPathDisplay, setCloudPathDisplay] = useState("Not available");
  const [cloudNotice, setCloudNotice] = useState(null);
  const [uploadedCloudRecord, setUploadedCloudRecord] = useState(null);

  // 4. Evidence Metadata State
  const [selectedFileForInspection, setSelectedFileForInspection] = useState(null);

  // 5. Blockchain State
  const [blockchainStatus, setBlockchainStatus] = useState("Not registered");
  const [transactionHash, setTransactionHash] = useState("Not available");
  const [blockchainTimestamp, setBlockchainTimestamp] = useState("Not available");
  const [isRegisteringOnChain, setIsRegisteringOnChain] = useState(false);

  // 6. Evidence Verification State
  const [verificationResult, setVerificationResult] = useState("Not verified");
  const [isVerifying, setIsVerifying] = useState(false);

  // Notifications
  const [userAlert, setUserAlert] = useState(null);

  const showAlert = (message, type = "info") => {
    setUserAlert({ message, type });
    setTimeout(() => setUserAlert(null), 6000);
  };

  /**
   * SECTION 1: SELECT FOLDER
   * Opens native OS folder picker using <input type="file" webkitdirectory>
   */
  const handleOpenFolderPicker = () => {
    if (folderInputRef.current) {
      folderInputRef.current.value = "";
      folderInputRef.current.click();
    }
  };

  const handleFolderChange = (e) => {
    const files = Array.from(e.target.files || []);

    if (!files || files.length === 0) {
      showAlert("Folder selection cancelled or no files were selected.", "info");
      return;
    }

    let detectedFolderName = "Selected Folder";
    let detectedRelativePath = "";

    const firstFile = files[0];
    if (firstFile && firstFile.webkitRelativePath) {
      const parts = firstFile.webkitRelativePath.split("/");
      detectedFolderName = parts[0] || "Selected Folder";
      detectedRelativePath = parts.slice(0, -1).join("/") || detectedFolderName;
    } else if (firstFile) {
      detectedFolderName = firstFile.name.split(".")[0] || "Evidence Folder";
      detectedRelativePath = "./" + detectedFolderName;
    }

    setSelectedFolderFiles(files);
    setFolderName(detectedFolderName);
    setFolderRelativePath(detectedRelativePath);
    setFolderSelected(true);

    // Reset downstream stages for newly selected folder
    setScannedFiles([]);
    setHasScanned(false);
    setCloudStatus("Pending Upload");
    setEvidenceIdDisplay("Not available");
    setCloudPathDisplay("Not available");
    setCloudNotice(null);
    setUploadedCloudRecord(null);
    setBlockchainStatus("Not registered");
    setTransactionHash("Not available");
    setBlockchainTimestamp("Not available");
    setVerificationResult("Not verified");
    setSelectedFileForInspection(files[0] || null);

    showAlert(`Folder "${detectedFolderName}" selected with ${files.length} file(s) detected. Click "Scan Folder" to begin analysis.`, "success");
  };

  /**
   * SECTION 2: SCAN FOLDER
   * The scan starts ONLY when the user explicitly clicks "Scan Folder".
   * Computes client-side SHA-256 for detected files in memory.
   */
  const handleScanFolder = async () => {
    if (!folderSelected || selectedFolderFiles.length === 0) {
      showAlert("Please select a folder first before clicking Scan Folder.", "error");
      return;
    }

    setIsScanning(true);
    setScanProgress(0);
    setScannedFiles([]);

    const totalFiles = selectedFolderFiles.length;
    const results = [];

    try {
      for (let i = 0; i < totalFiles; i++) {
        const file = selectedFolderFiles[i];

        try {
          const fileSizeKb = (file.size / 1024).toFixed(2);
          const ext = file.name.includes(".") ? file.name.split(".").pop().toUpperCase() : "RAW";

          let classification = "Forensic Asset (" + ext + ")";
          if (["EXE", "DLL", "ELF", "SYS"].includes(ext)) {
            classification = "Ransomware Binary (" + ext + ")";
          } else if (["PCAP", "PCAPNG"].includes(ext)) {
            classification = "Network Packet Capture";
          } else if (["RAW", "DMP", "MEM"].includes(ext)) {
            classification = "Volatile Memory Dump";
          } else if (["E01", "DD", "IMG"].includes(ext)) {
            classification = "Disk Forensic Image";
          } else if (["LOG", "EVTX", "JSON"].includes(ext)) {
            classification = "Security Event Log";
          }

          const sha256Hash = await computeClientSHA256(file);

          results.push({
            id: i + 1,
            fileName: file.name,
            relativePath: file.webkitRelativePath || file.name,
            fileSize: fileSizeKb + " KB",
            rawBytesSize: file.size,
            fileType: file.type || "application/octet-stream",
            classification,
            sha256Hash,
            status: "Ready for Upload",
            nativeFile: file
          });
        } catch (fileErr) {
          console.error(`Error reading ${file.name}:`, fileErr);
          results.push({
            id: i + 1,
            fileName: file.name,
            relativePath: file.webkitRelativePath || file.name,
            fileSize: "Unknown",
            rawBytesSize: file.size || 0,
            fileType: file.type || "unknown",
            classification: "Unreadable",
            status: "Error Reading File",
            nativeFile: file
          });
        }

        setScanProgress(Math.round(((i + 1) / totalFiles) * 100));
      }

      setScannedFiles(results);
      setHasScanned(true);
      setIsScanning(false);

      if (results.length > 0) {
        setSelectedFileForInspection(results[0]);
      }

      showAlert(`Folder scan complete. Identified ${results.length} evidence file(s).`, "success");
      return results;
    } catch (err) {
      console.error("Scan error:", err);
      setIsScanning(false);
      showAlert("Folder scan failed: " + err.message, "error");
      return [];
    }
  };

  /**
   * SECTION 3: CLOUD STORAGE ACTION
   * Uploads the selected, scanned evidence file to Pinata IPFS through the Node backend.
   * Uploads ONLY when user explicitly clicks "Upload to Cloud".
   */
  const handleUploadToCloud = async ({
    targetFile: targetFileOverride,
    sha256Hash: hashOverride,
    scannedFiles: scannedFilesOverride,
    hasScanned: hasScannedOverride
  } = {}) => {
    const activeScannedFiles = scannedFilesOverride || scannedFiles;
    const activeHasScanned = hasScannedOverride ?? hasScanned;
    if (!folderSelected || selectedFolderFiles.length === 0) {
      showAlert("No file selected for upload. Please select a folder or file first.", "error");
      return;
    }
    if (!activeHasScanned || activeScannedFiles.length === 0) {
      showAlert("Please scan the folder before initiating cloud upload.", "error");
      return;
    }

    const targetItem = selectedFileForInspection || scannedFiles[0];
    const targetFile = targetFileOverride || targetItem?.nativeFile || selectedFolderFiles[0];

    if (!targetFile) {
      showAlert("Selected file reference is missing.", "error");
      return;
    }
    const expectedHash = hashOverride || activeScannedFiles.find((item) => item.nativeFile === targetFile)?.sha256Hash;
    if (!expectedHash) {
      showAlert("The selected file has no scan hash. Scan it again before upload.", "error");
      return;
    }

    try {
      setCloudStatus("Pinning to Pinata IPFS...");
      const record = await uploadEvidenceToCloud({
        file: targetFile
      });
      if (record.sha256Hash?.toLowerCase() !== expectedHash.toLowerCase()) {
        throw new Error("Uploaded file bytes do not match the selected file's scanned SHA-256 hash. Re-scan and upload the selected file again.");
      }

      setUploadedCloudRecord(record);
      setCloudStatus("Pinned to IPFS ✓");
      setEvidenceIdDisplay(record.evidenceId);
      setCloudPathDisplay(record.cid);
      setCloudNotice({
        title: "Pinata IPFS Upload Successful",
        message: `File "${record.originalFileName}" (${record.fileSize}) pinned to IPFS.\nCID: ${record.cid}${record.ipfsGatewayUrl ? `\nGateway: ${record.ipfsGatewayUrl}` : ""}`
      });

      showAlert(`Upload Successful! CID: ${record.cid?.slice(0, 24)}...`, "success");
      return record;
    } catch (err) {
      console.error("Cloud storage upload failure:", err);
      setUploadedCloudRecord(null);
      setCloudStatus("Upload Failed");
      setEvidenceIdDisplay("—");
      setCloudPathDisplay("—");

      // Make the PINATA_JWT missing case obvious
      const isPinataJwtMalformed = err.message?.includes("PINATA_JWT is malformed");
      const isPinataJwtMissing = err.message?.includes("PINATA_JWT is not configured");
      const isPinataJwtRejected = err.message?.includes("Pinata rejected PINATA_JWT");

      setCloudNotice({
        title: isPinataJwtRejected
          ? "Pinata JWT Rejected"
          : isPinataJwtMalformed
          ? "Pinata JWT Invalid Format"
          : isPinataJwtMissing
          ? "Pinata JWT Not Configured"
          : "Upload Failed",
        message: isPinataJwtRejected
          ? `${err.message} Update PINATA_JWT in the root .env file, then restart the backend.`
          : isPinataJwtMalformed
          ? `${err.message} Copy the full JWT exactly, without truncation or extra spaces.`
          : isPinataJwtMissing
          ? "Add your Pinata JWT to the .env file:\n  1. Go to https://app.pinata.cloud → API Keys\n  2. Create a new key with pinFileToIPFS permission\n  3. Open .env and set: PINATA_JWT=eyJ...\n  4. Restart the backend: npm run backend"
          : err.message
      });

      showAlert(
        isPinataJwtRejected
          ? "Pinata rejected PINATA_JWT. Check the complete token and upload permission."
          : isPinataJwtMalformed
          ? "PINATA_JWT must be a complete JWT. Update the root .env and restart the backend."
          : isPinataJwtMissing
          ? "Pinata JWT not configured — add it to .env and restart the backend."
          : `Upload Failed: ${err.message}`,
        "error"
      );
      throw err;
    }

  };

  /**
   * SECTION 5: BLOCKCHAIN REGISTRATION
   * Executes blockchain transaction via ethers.js / MetaMask on Ethereum Sepolia.
   */
  const handleRegisterOnBlockchain = async (overrides = {}) => {
    const activeScannedFiles = overrides.scannedFiles || scannedFiles;
    const activeHasScanned = overrides.hasScanned ?? hasScanned;

    if (!activeHasScanned || activeScannedFiles.length === 0) {
      showAlert("Please scan folder files first before attempting blockchain registration.", "error");
      return;
    }

    const activeCloudRecord = overrides.cloudRecord || uploadedCloudRecord;
    const activeCid =
      activeCloudRecord?.cid ||
      (cloudPathDisplay && cloudPathDisplay !== "—" && cloudPathDisplay !== "Not available" ? cloudPathDisplay : "");

    if (!isValidIpfsCid(activeCid)) {
      showAlert(
        "Real IPFS CID not found. Configure PINATA_JWT in .env and click 'Upload to Cloud' before registering on Ethereum Sepolia (local storage is not IPFS).",
        "error"
      );
      return;
    }

    setIsRegisteringOnChain(true);
    const targetFile = overrides.targetFile || selectedFileForInspection || activeScannedFiles[0];

    try {
      const activeEvidenceId =
        activeCloudRecord?.evidenceId ||
        ((evidenceIdDisplay && evidenceIdDisplay !== "Not available" && evidenceIdDisplay !== "—")
          ? evidenceIdDisplay
          : `EV-2026-${Date.now().toString().slice(-6)}`);

      const activeFileName =
        targetFile?.fileName || targetFile?.name || activeCloudRecord?.originalFileName || "evidence.bin";
      const activeCaseId = `CASE-2026-${(folderName || "FORENSIC").toUpperCase().replace(/\s+/g, "_")}`;

      let activeSha256 = targetFile?.sha256Hash || "";
      if (!activeSha256 && targetFile?.nativeFile) {
        activeSha256 = await computeClientSHA256(targetFile.nativeFile);
      } else if (!activeSha256 && selectedFolderFiles[0]) {
        activeSha256 = await computeClientSHA256(selectedFolderFiles[0]);
      }

      if (!activeSha256) {
        throw new Error("SHA-256 hash is missing. Click 'Scan Folder' first to compute the file hash.");
      }
      if (!activeCloudRecord?.sha256Hash || activeCloudRecord.sha256Hash.toLowerCase() !== activeSha256.toLowerCase()) {
        throw new Error("The uploaded file does not match the selected evidence hash. Upload the same scanned file before blockchain registration.");
      }

      // Connect to Ethereum Sepolia blockchain integration
      const record = await onRegisterEvidence({
        evidenceId: activeEvidenceId,
        caseId: activeCaseId,
        cid: activeCid,
        sha256Hash: activeSha256,
        hashCommitment: activeSha256,
        fileName: activeFileName,
        evidenceType: `${targetFile?.classification || "Forensic Asset"} - ${activeFileName}`,
        investigatorBadge: walletAccount ? `OFFICER-${walletAccount.slice(2, 6).toUpperCase()}` : "INVESTIGATOR-01",
        location: `Evidence ID: ${activeEvidenceId} (Folder: ${folderName})`,
        notes: `Forensic record for ${activeFileName} (${targetFile?.fileSize || "scanned"})`,
        metadata: JSON.stringify({
          caseId: activeCaseId,
          evidenceId: activeEvidenceId,
          fileName: activeFileName,
          folder: folderName,
          fileSize: targetFile?.fileSize || "scanned"
        }),
        walletSigner,
        currentBlockNumber: blockNumber
      });

      if (record) {
        setBlockchainStatus(`Registered on Sepolia Block #${record.blockNumber}`);
        setTransactionHash(record.txHash || "Not available");
        setBlockchainTimestamp(
          record.uploadedAt ? new Date(record.uploadedAt * 1000).toLocaleString() : new Date().toLocaleString()
        );
        setIsRegisteringOnChain(false);
        showAlert(`Blockchain Registration Succeeded! Sealed in Sepolia Block #${record.blockNumber}.`, "success");
        return record;
      }
      setIsRegisteringOnChain(false);
    } catch (err) {
      console.error("Blockchain registration error:", err);
      setIsRegisteringOnChain(false);
      setBlockchainStatus("Registration Failed");
      const errorMsg = formatBlockchainError(err);
      showAlert("Blockchain transaction failed: " + errorMsg, "error");
    }
  };

  /**
   * SECTION 5: EVIDENCE VERIFICATION (Live Ethereum Sepolia getEvidence + SHA-256 comparison)
   */
  const handleVerifyEvidence = async (overrides = {}) => {
    const activeEvidenceId =
      overrides.evidenceId ||
      ((evidenceIdDisplay && evidenceIdDisplay !== "Not available" && evidenceIdDisplay !== "—")
        ? evidenceIdDisplay
        : uploadedCloudRecord?.evidenceId);

    let targetRecord = null;
    if (activeEvidenceId) {
      targetRecord = existingRecords.find((r) => (r.evidenceId === activeEvidenceId || r.id === activeEvidenceId));
    }
    if (!targetRecord && selectedFileForInspection) {
      targetRecord = existingRecords.find((r) => r.fileName === selectedFileForInspection.fileName);
    }
    if (!targetRecord && existingRecords.length > 0) {
      targetRecord = existingRecords[0];
    }

    const idToVerify = overrides.evidenceId || activeEvidenceId || targetRecord?.evidenceId || targetRecord?.id;

    if (!idToVerify) {
      showAlert("Please upload/register evidence or select a registered record to verify.", "info");
      return;
    }

    // Compute real SHA-256 from the currently selected local file when available
    let candidateHash = overrides.sha256Hash || selectedFileForInspection?.sha256Hash || "";
    if (!candidateHash && selectedFileForInspection?.nativeFile) {
      candidateHash = await computeClientSHA256(selectedFileForInspection.nativeFile);
    } else if (!candidateHash && selectedFolderFiles[0]) {
      candidateHash = await computeClientSHA256(selectedFolderFiles[0]);
    }

    setIsVerifying(true);
    try {
      const result = await onVerifyHash(idToVerify, candidateHash);
      if (result.status === "VERIFIED") {
        setVerificationResult(
          `Verified: SHA-256 matches Ethereum Sepolia record "${idToVerify}" (Registered by ${result.onChain?.registeredBy || "unknown"})`
        );
        showAlert("Evidence Verified: SHA-256 hash matches Ethereum Sepolia on-chain record!", "success");
      } else if (result.status === "TAMPERED") {
        setVerificationResult(
          `TAMPERED: SHA-256 mismatch against Ethereum Sepolia record "${idToVerify}"!`
        );
        showAlert("CRITICAL TAMPER DETECTED: Current file hash does not match Ethereum Sepolia!", "error");
      } else {
        setVerificationResult(
          `Unverified (On-chain record "${idToVerify}" found, select the original file to compare SHA-256)`
        );
        showAlert("On-chain record found, but original file SHA-256 hash is needed to verify integrity.", "info");
      }
      setIsVerifying(false);
      return result;
    } catch (err) {
      console.error("Verification error:", err);
      const msg = formatBlockchainError(err);
      setIsVerifying(false);
      setVerificationResult("Verification Failed: " + msg);
      showAlert("Verification failed: " + msg, "error");
    }
  };

  /**
   * UNIFIED END-TO-END PIPELINE HANDLER
   * Passes freshly returned values directly to avoid stale React state closures.
   */
  const handleRunFullPipeline = async () => {
    if (!folderSelected || selectedFolderFiles.length === 0) {
      showAlert("Please select a folder or file first to run the pipeline.", "error");
      return;
    }

    try {
      showAlert("Starting unified forensic integrity pipeline...", "info");

      // Step 1: Scan Folder & compute SHA-256
      const scanResults = await handleScanFolder();
      if (!scanResults || scanResults.length === 0) return;

      // Step 2: Upload to Cloud (Pinata/IPFS)
      const cloudRecord = await handleUploadToCloud({
        targetFile: scanResults[0].nativeFile,
        sha256Hash: scanResults[0].sha256Hash,
        scannedFiles: scanResults,
        hasScanned: true
      });
      if (!cloudRecord) return;

      // Step 3: Register on Ethereum Sepolia via MetaMask
      const chainRecord = await handleRegisterOnBlockchain({
        scannedFiles: scanResults,
        hasScanned: true,
        targetFile: scanResults[0],
        cloudRecord
      });

      // Step 4: Verify Evidence Integrity against live Sepolia record
      if (chainRecord) {
        await handleVerifyEvidence({
          evidenceId: chainRecord.evidenceId,
          sha256Hash: scanResults[0].sha256Hash
        });
      }
    } catch (err) {
      showAlert("Pipeline execution stopped: " + formatBlockchainError(err), "error");
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "24px" }}>
      {/* Hidden native folder input with webkitdirectory */}
      <input
        type="file"
        ref={folderInputRef}
        onChange={handleFolderChange}
        webkitdirectory=""
        directory=""
        multiple
        style={{ display: "none" }}
      />

      {/* User Alert Banner */}
      {userAlert && (
        <div style={{
          background: userAlert.type === "error"
            ? "rgba(255, 51, 102, 0.15)"
            : userAlert.type === "success"
            ? "rgba(0, 255, 157, 0.12)"
            : "rgba(0, 240, 255, 0.12)",
          border: `1px solid ${userAlert.type === "error" ? "var(--crimson-tampered)" : userAlert.type === "success" ? "var(--emerald-verified)" : "var(--cyan-primary)"}`,
          borderRadius: "var(--radius-md)",
          padding: "12px 18px",
          display: "flex",
          alignItems: "center",
          gap: "12px",
          animation: "modal-fade-in 0.2s ease"
        }}>
          {userAlert.type === "error" ? (
            <AlertCircle size={18} color="var(--crimson-tampered)" />
          ) : (
            <CheckCircle2 size={18} color={userAlert.type === "success" ? "var(--emerald-verified)" : "var(--cyan-primary)"} />
          )}
          <span style={{ fontSize: "0.85rem", color: "#fff", fontWeight: "600" }}>
            {userAlert.message}
          </span>
        </div>
      )}

      {/* Pipeline Control Header Banner */}
      <div style={{
        background: "linear-gradient(135deg, rgba(13, 20, 36, 0.9), rgba(6, 9, 17, 0.95))",
        border: "1px solid var(--border-highlight)",
        borderRadius: "var(--radius-md)",
        padding: "16px 22px",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        flexWrap: "wrap",
        gap: "16px",
        boxShadow: "0 4px 20px rgba(0, 240, 255, 0.08)"
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
          <div style={{
            width: "36px",
            height: "36px",
            borderRadius: "8px",
            background: "rgba(0, 240, 255, 0.15)",
            border: "1px solid var(--cyan-primary)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center"
          }}>
            <Sparkles size={20} color="var(--cyan-primary)" />
          </div>
          <div>
            <div style={{ fontSize: "0.95rem", fontWeight: "800", color: "#fff" }}>
              UNIFIED FORENSIC EVIDENCE PIPELINE
            </div>
            <div style={{ fontSize: "0.75rem", color: "var(--text-muted)" }}>
              Step-by-step or 1-Click Execution: Select Folder &rarr; Scan Folder &rarr; Cloud Upload &rarr; Blockchain Seal &rarr; Evidence Verification
            </div>
          </div>
        </div>

        <button
          type="button"
          id="runFullPipelineButton"
          onClick={handleRunFullPipeline}
          disabled={!folderSelected || isScanning || isRegisteringOnChain || isVerifying}
          className="cyber-btn cyber-btn-primary"
          style={{
            padding: "10px 22px",
            fontSize: "0.88rem",
            fontWeight: "700",
            opacity: !folderSelected ? 0.5 : 1,
            cursor: !folderSelected ? "not-allowed" : "pointer",
            boxShadow: "0 0 15px var(--cyan-glow)"
          }}
        >
          <Sparkles size={16} />
          <span>Run Complete Workflow (1-Click Pipeline)</span>
        </button>
      </div>

      {/* ================================================================ */}
      {/* 1. EVIDENCE COLLECTION SECTION                                   */}
      {/* ================================================================ */}
      <div className="cyber-card" style={{ padding: "24px" }}>
        <div style={{
          display: "flex",
          alignItems: "center",
          gap: "10px",
          marginBottom: "16px",
          paddingBottom: "12px",
          borderBottom: "1px solid var(--border-subtle)"
        }}>
          <FolderOpen size={20} color="var(--cyan-primary)" />
          <h2 style={{ fontSize: "1.15rem", fontWeight: "800", color: "#fff" }}>
            Evidence Collection
          </h2>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "12px" }}>
            <p style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
              Select an evidence folder from your computer using the native operating system interface.
            </p>

            <button
              type="button"
              id="selectFolderButton"
              onClick={handleOpenFolderPicker}
              className="cyber-btn cyber-btn-primary"
              style={{ padding: "10px 20px", fontSize: "0.88rem" }}
            >
              <FolderOpen size={16} />
              <span>Select Folder</span>
            </button>
          </div>

          {/* Folder Details Box */}
          <div style={{
            background: "rgba(6, 9, 17, 0.7)",
            border: "1px solid var(--border-subtle)",
            borderRadius: "var(--radius-sm)",
            padding: "16px 20px",
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
            gap: "16px"
          }}>
            <div>
              <div style={{ fontSize: "0.72rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700" }}>
                Selected Folder:
              </div>
              <div style={{ fontSize: "1rem", fontWeight: "700", color: folderSelected ? "var(--cyan-primary)" : "var(--text-muted)", marginTop: "4px" }}>
                {folderSelected ? folderName : "[ None selected ]"}
              </div>
              {folderSelected && folderRelativePath && (
                <div style={{ fontSize: "0.72rem", color: "var(--text-dim)", fontFamily: "var(--font-mono)", marginTop: "2px" }}>
                  Path: {folderRelativePath}
                </div>
              )}
            </div>

            <div>
              <div style={{ fontSize: "0.72rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700" }}>
                Files Detected:
              </div>
              <div style={{ fontSize: "1.1rem", fontWeight: "800", color: folderSelected ? "var(--emerald-verified)" : "var(--text-muted)", fontFamily: "var(--font-mono)", marginTop: "4px" }}>
                {selectedFolderFiles.length}
              </div>
            </div>
          </div>

          {/* Explicit Scan Folder Trigger */}
          <div style={{ display: "flex", justifyContent: "flex-end", marginTop: "4px" }}>
            <button
              type="button"
              id="scanFolderButton"
              onClick={handleScanFolder}
              disabled={!folderSelected || isScanning}
              className="cyber-btn cyber-btn-emerald"
              style={{
                padding: "10px 22px",
                fontSize: "0.88rem",
                opacity: !folderSelected ? 0.4 : 1,
                cursor: !folderSelected ? "not-allowed" : "pointer"
              }}
            >
              <Search size={16} />
              <span>{isScanning ? `Scanning (${scanProgress}%)...` : "Scan Folder"}</span>
            </button>
          </div>
        </div>
      </div>

      {/* ================================================================ */}
      {/* 2. SCAN RESULTS SECTION                                          */}
      {/* ================================================================ */}
      <div className="cyber-card" style={{ padding: "24px" }}>
        <div style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          marginBottom: "16px",
          paddingBottom: "12px",
          borderBottom: "1px solid var(--border-subtle)"
        }}>
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <Search size={18} color="var(--cyan-primary)" />
            <h2 style={{ fontSize: "1.15rem", fontWeight: "800", color: "#fff" }}>
              Scan Results
            </h2>
          </div>
          {hasScanned && (
            <span className="status-pill status-verified" style={{ fontSize: "0.68rem" }}>
              {scannedFiles.length} File(s) Processed
            </span>
          )}
        </div>

        {!hasScanned ? (
          <div style={{
            padding: "24px",
            textAlign: "center",
            color: "var(--text-dim)",
            fontSize: "0.82rem",
            background: "rgba(6, 9, 17, 0.4)",
            borderRadius: "var(--radius-sm)",
            border: "1px dashed var(--border-subtle)"
          }}>
            [ No scan performed yet. Select a folder and click "Scan Folder" to display results ]
          </div>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.82rem", textAlign: "left" }}>
              <thead>
                <tr style={{
                  background: "rgba(10, 15, 29, 0.8)",
                  borderBottom: "1px solid var(--border-subtle)",
                  color: "var(--text-muted)",
                  fontSize: "0.72rem",
                  textTransform: "uppercase"
                }}>
                  <th style={{ padding: "10px 14px" }}>#</th>
                  <th style={{ padding: "10px 14px" }}>File Name</th>
                  <th style={{ padding: "10px 14px" }}>Relative Path</th>
                  <th style={{ padding: "10px 14px" }}>Classification</th>
                  <th style={{ padding: "10px 14px" }}>File Size</th>
                  <th style={{ padding: "10px 14px" }}>Status</th>
                </tr>
              </thead>
              <tbody>
                {scannedFiles.map((file, idx) => (
                  <tr
                    key={idx}
                    onClick={() => {
                      setSelectedFileForInspection(file);
                    }}
                    style={{
                      borderBottom: "1px solid rgba(255, 255, 255, 0.04)",
                      cursor: "pointer",
                      background: selectedFileForInspection?.fileName === file.fileName ? "rgba(0, 240, 255, 0.05)" : "transparent"
                    }}
                  >
                    <td style={{ padding: "10px 14px", color: "var(--text-dim)", fontFamily: "var(--font-mono)" }}>{idx + 1}</td>
                    <td style={{ padding: "10px 14px", fontWeight: "700", color: "#fff" }}>{file.fileName}</td>
                    <td style={{ padding: "10px 14px", fontFamily: "var(--font-mono)", color: "var(--text-dim)", fontSize: "0.75rem" }}>{file.relativePath}</td>
                    <td style={{ padding: "10px 14px", color: "var(--text-muted)" }}>{file.classification}</td>
                    <td style={{ padding: "10px 14px", fontFamily: "var(--font-mono)", color: "var(--text-dim)" }}>{file.fileSize}</td>
                    <td style={{ padding: "10px 14px" }}>
                      <span className="status-pill status-verified" style={{ fontSize: "0.68rem" }}>
                        {file.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* ================================================================ */}
      {/* 3. CLOUD EVIDENCE STORAGE SECTION                                */}
      {/* ================================================================ */}
      <div className="cyber-card" style={{ padding: "24px" }}>
        <div style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          marginBottom: "16px",
          paddingBottom: "12px",
          borderBottom: "1px solid var(--border-subtle)"
        }}>
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <CloudUpload size={18} color="var(--cyan-primary)" />
            <h2 style={{ fontSize: "1.15rem", fontWeight: "800", color: "#fff" }}>
              Pinata IPFS Storage
            </h2>
          </div>

          <button
            type="button"
            id="uploadToCloudButton"
            onClick={handleUploadToCloud}
            className="cyber-btn cyber-btn-primary"
            style={{ padding: "9px 18px", fontSize: "0.85rem" }}
          >
            <CloudUpload size={16} />
            <span>Upload to Cloud</span>
          </button>
        </div>

        {cloudNotice && (
          <div style={{
            background: "rgba(0, 240, 255, 0.08)",
            border: "1px solid var(--border-highlight)",
            borderRadius: "var(--radius-sm)",
            padding: "12px 16px",
            marginBottom: "16px",
            display: "flex",
            alignItems: "flex-start",
            gap: "10px",
            fontSize: "0.8rem"
          }}>
            <Info size={18} color="var(--cyan-primary)" style={{ flexShrink: 0, marginTop: "2px" }} />
            <div>
              <div style={{ fontWeight: "700", color: "var(--cyan-primary)" }}>{cloudNotice.title}</div>
              <div style={{ color: "var(--text-muted)", marginTop: "2px" }}>{cloudNotice.message}</div>
            </div>
          </div>
        )}

        <div style={{
          background: "rgba(6, 9, 17, 0.7)",
          border: "1px solid var(--border-subtle)",
          borderRadius: "var(--radius-sm)",
          padding: "16px 20px",
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
          gap: "16px"
        }}>
          <div>
            <div style={{ fontSize: "0.72rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700" }}>
              Cloud Status:
            </div>
            <div style={{ fontSize: "0.95rem", fontWeight: "700", color: cloudStatus.includes("not configured") ? "var(--amber-pending)" : "var(--text-muted)", marginTop: "4px" }}>
              {cloudStatus}
            </div>
          </div>

          <div>
            <div style={{ fontSize: "0.72rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700" }}>
              Evidence ID:
            </div>
            <div style={{ fontSize: "0.95rem", fontWeight: "700", color: "var(--text-muted)", fontFamily: "var(--font-mono)", marginTop: "4px" }}>
              {evidenceIdDisplay}
            </div>
          </div>

          <div style={{ gridColumn: "span 2" }}>
            <div style={{ fontSize: "0.72rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700" }}>
              IPFS CID:
            </div>
            <div style={{ fontSize: "0.8rem", color: cloudPathDisplay !== "Not available" && cloudPathDisplay !== "Upload Failed" ? "var(--cyan-primary)" : "var(--text-muted)", fontFamily: "var(--font-mono)", marginTop: "4px", wordBreak: "break-all" }}>
              {cloudPathDisplay}
            </div>
            {uploadedCloudRecord?.ipfsGatewayUrl && (
              <a
                href={uploadedCloudRecord.ipfsGatewayUrl}
                target="_blank"
                rel="noopener noreferrer"
                style={{ fontSize: "0.72rem", color: "var(--cyan-primary)", display: "flex", alignItems: "center", gap: "4px", marginTop: "4px" }}
              >
                View on IPFS Gateway ↗
              </a>
            )}
          </div>
        </div>

        {/* Detailed Evidence Information Display Area */}
        <div style={{
          marginTop: "16px",
          padding: "14px 18px",
          background: "rgba(6, 9, 17, 0.4)",
          border: "1px solid rgba(255, 255, 255, 0.04)",
          borderRadius: "var(--radius-sm)",
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
          gap: "12px",
          fontSize: "0.78rem"
        }}>
          <div>
            <span style={{ color: "var(--text-dim)" }}>Original File Name:</span>{" "}
            <strong style={{ color: "#fff" }}>{selectedFileForInspection?.fileName || "Not available"}</strong>
          </div>
          <div>
            <span style={{ color: "var(--text-dim)" }}>File Size:</span>{" "}
            <strong style={{ color: "#fff" }}>{selectedFileForInspection?.fileSize || "Not available"}</strong>
          </div>
          <div>
            <span style={{ color: "var(--text-dim)" }}>File Type:</span>{" "}
            <strong style={{ color: "#fff" }}>{selectedFileForInspection?.fileType || "Not available"}</strong>
          </div>
          <div>
            <span style={{ color: "var(--text-dim)" }}>Upload Timestamp:</span>{" "}
            <strong style={{ color: "var(--text-muted)" }}>{uploadedCloudRecord?.uploadTimeString || "Not available yet"}</strong>
          </div>
          <div>
            <span style={{ color: "var(--text-dim)" }}>Storage Provider:</span>{" "}
            <strong style={{ color: uploadedCloudRecord ? "var(--cyan-primary)" : "var(--text-muted)" }}>
              {uploadedCloudRecord?.storageProvider || "Pending Upload"}
            </strong>
          </div>
        </div>
      </div>

      {/* ================================================================ */}
      {/* 3b. DETECTION RESULTS SECTION (shown after cloud upload)         */}
      {/* ================================================================ */}
      {uploadedCloudRecord?.analysisReport && (() => {
        const report = uploadedCloudRecord.analysisReport;
        const classification = report.final_classification || "INCONCLUSIVE";
        const isRansomware = classification === "RANSOMWARE DETECTED";
        const isSuspicious = classification === "SUSPICIOUS";
        const isClear = classification === "NO KNOWN RANSOMWARE INDICATORS DETECTED";
        const isInconclusive = classification === "INCONCLUSIVE";

        const statusColor = isRansomware
          ? "var(--crimson-tampered)"
          : isSuspicious
          ? "var(--amber-pending)"
          : isClear
          ? "var(--emerald-verified)"
          : "var(--text-muted)";

        const statusBg = isRansomware
          ? "rgba(255, 51, 102, 0.12)"
          : isSuspicious
          ? "rgba(255, 184, 0, 0.1)"
          : isClear
          ? "rgba(0, 255, 157, 0.1)"
          : "rgba(255,255,255,0.04)";

        const StatusIcon = isRansomware
          ? ShieldAlert
          : isSuspicious
          ? AlertTriangle
          : isClear
          ? ShieldCheck
          : ShieldOff;

        const yara = report.yara_results || {};
        const ml = report.ml_classification || {};
        const entropy = report.entropy_analysis || {};
        const fileId = report.file_identification || {};
        const structural = report.structural_analysis || {};
        const threatIntel = report.threat_intelligence || {};

        return (
          <div className="cyber-card" style={{ padding: "24px", borderColor: isRansomware ? "rgba(255,51,102,0.4)" : isSuspicious ? "rgba(255,184,0,0.3)" : "var(--border-subtle)" }}>
            {/* Section Header */}
            <div style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              marginBottom: "20px",
              paddingBottom: "14px",
              borderBottom: "1px solid var(--border-subtle)"
            }}>
              <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                <FileSearch size={20} color={statusColor} />
                <h2 style={{ fontSize: "1.15rem", fontWeight: "800", color: "#fff" }}>
                  Ransomware Detection Results
                </h2>
                <span style={{ fontSize: "0.65rem", color: "var(--text-dim)", background: "rgba(255,255,255,0.05)", padding: "2px 8px", borderRadius: "var(--radius-full)", fontFamily: "var(--font-mono)" }}>
                  {report.scanner_version || "AegisGuard v2.4-ML"}
                </span>
              </div>
              <span style={{
                fontSize: "0.78rem",
                fontWeight: "800",
                color: statusColor,
                background: statusBg,
                border: `1px solid ${statusColor}`,
                padding: "5px 12px",
                borderRadius: "var(--radius-full)",
                display: "flex",
                alignItems: "center",
                gap: "6px",
                textTransform: "uppercase",
                letterSpacing: "0.04em"
              }}>
                <StatusIcon size={14} />
                {classification}
              </span>
            </div>

            {/* Verdict Banner */}
            <div style={{
              background: statusBg,
              border: `1px solid ${statusColor}`,
              borderRadius: "var(--radius-md)",
              padding: "14px 18px",
              display: "flex",
              alignItems: "flex-start",
              gap: "14px",
              marginBottom: "20px"
            }}>
              <StatusIcon size={22} color={statusColor} style={{ flexShrink: 0, marginTop: "2px" }} />
              <div>
                <div style={{ fontSize: "0.88rem", fontWeight: "700", color: statusColor }}>
                  {isRansomware ? "⚠ RANSOMWARE DETECTED — Evidence file exhibits confirmed ransomware indicators" :
                   isSuspicious ? "⚡ SUSPICIOUS — Evidence file exhibits anomalous or malicious characteristics" :
                   isClear ? "✓ CLEAN — No known ransomware indicators detected in this evidence file" :
                   "◌ INCONCLUSIVE — Analysis could not complete or file is empty/unreadable"}
                </div>
                <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginTop: "6px", lineHeight: "1.5" }}>
                  {report.explanation}
                </div>
              </div>
            </div>

            {/* Metrics Grid */}
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))", gap: "12px", marginBottom: "20px" }}>
              {/* File Type */}
              <div style={{ background: "rgba(6, 9, 17, 0.7)", border: "1px solid rgba(255,255,255,0.06)", borderRadius: "var(--radius-sm)", padding: "12px 14px" }}>
                <div style={{ fontSize: "0.68rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700", marginBottom: "4px" }}>Actual File Type</div>
                <div style={{ fontSize: "0.82rem", fontWeight: "700", color: "#fff" }}>{report.actual_file_type || fileId.format_name || "Unknown"}</div>
                {fileId.mime_type && <div style={{ fontSize: "0.68rem", color: "var(--text-dim)", fontFamily: "var(--font-mono)", marginTop: "2px" }}>{fileId.mime_type}</div>}
              </div>

              {/* File Size */}
              <div style={{ background: "rgba(6, 9, 17, 0.7)", border: "1px solid rgba(255,255,255,0.06)", borderRadius: "var(--radius-sm)", padding: "12px 14px" }}>
                <div style={{ fontSize: "0.68rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700", marginBottom: "4px" }}>File Size</div>
                <div style={{ fontSize: "0.82rem", fontWeight: "700", color: "#fff" }}>{report.file_size || "—"}</div>
              </div>

              {/* Shannon Entropy */}
              <div style={{ background: "rgba(6, 9, 17, 0.7)", border: "1px solid rgba(255,255,255,0.06)", borderRadius: "var(--radius-sm)", padding: "12px 14px" }}>
                <div style={{ fontSize: "0.68rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700", marginBottom: "4px" }}>Shannon Entropy</div>
                <div style={{
                  fontSize: "0.95rem",
                  fontWeight: "800",
                  color: entropy.overall_entropy >= 7.3 ? "var(--crimson-tampered)" : entropy.overall_entropy >= 6.8 ? "var(--amber-pending)" : "var(--emerald-verified)",
                  fontFamily: "var(--font-mono)"
                }}>
                  {entropy.overall_entropy !== undefined ? entropy.overall_entropy.toFixed(2) : "—"} / 8.00
                </div>
                {entropy.assessment && <div style={{ fontSize: "0.65rem", color: "var(--text-dim)", marginTop: "2px", lineHeight: "1.3" }}>{entropy.assessment.split(" - ")[0] || entropy.assessment}</div>}
              </div>

              {/* YARA Matches */}
              <div style={{ background: "rgba(6, 9, 17, 0.7)", border: `1px solid ${yara.matches_count > 0 ? "rgba(255,51,102,0.3)" : "rgba(255,255,255,0.06)"}`, borderRadius: "var(--radius-sm)", padding: "12px 14px" }}>
                <div style={{ fontSize: "0.68rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700", marginBottom: "4px" }}>YARA Matches</div>
                <div style={{ fontSize: "0.95rem", fontWeight: "800", color: yara.matches_count > 0 ? "var(--crimson-tampered)" : "var(--emerald-verified)", fontFamily: "var(--font-mono)" }}>
                  {yara.matches_count !== undefined ? yara.matches_count : "—"}
                </div>
                <div style={{ fontSize: "0.68rem", color: "var(--text-dim)", marginTop: "2px" }}>{yara.engine_status || "—"}</div>
              </div>

              {/* ML Confidence */}
              <div style={{ background: "rgba(6, 9, 17, 0.7)", border: `1px solid ${ml.confidence_score >= 75 ? "rgba(255,51,102,0.3)" : ml.confidence_score >= 50 ? "rgba(255,184,0,0.3)" : "rgba(255,255,255,0.06)"}`, borderRadius: "var(--radius-sm)", padding: "12px 14px" }}>
                <div style={{ fontSize: "0.68rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700", marginBottom: "4px" }}>ML Confidence</div>
                <div style={{
                  fontSize: "0.95rem",
                  fontWeight: "800",
                  fontFamily: "var(--font-mono)",
                  color: ml.confidence_score >= 75 ? "var(--crimson-tampered)" : ml.confidence_score >= 50 ? "var(--amber-pending)" : "var(--emerald-verified)"
                }}>
                  {ml.confidence_score !== undefined ? `${ml.confidence_score}%` : "—"}
                </div>
                <div style={{ fontSize: "0.68rem", color: "var(--text-dim)", marginTop: "2px" }}>{ml.classification || "—"}</div>
              </div>

              {/* Threat Intel */}
              <div style={{ background: "rgba(6, 9, 17, 0.7)", border: `1px solid ${threatIntel.match_found ? "rgba(255,51,102,0.4)" : "rgba(255,255,255,0.06)"}`, borderRadius: "var(--radius-sm)", padding: "12px 14px" }}>
                <div style={{ fontSize: "0.68rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700", marginBottom: "4px" }}>Threat Intel IOC</div>
                <div style={{ fontSize: "0.82rem", fontWeight: "800", color: threatIntel.match_found ? "var(--crimson-tampered)" : "var(--emerald-verified)" }}>
                  {threatIntel.match_found ? "⚠ MATCH FOUND" : "✓ No Match"}
                </div>
                {threatIntel.malware_family && <div style={{ fontSize: "0.68rem", color: "var(--crimson-tampered)", fontWeight: "700", marginTop: "2px" }}>{threatIntel.malware_family}</div>}
              </div>
            </div>

            {/* Extension Mismatch Alert */}
            {fileId.extension_mismatch && (
              <div style={{
                background: "rgba(255, 51, 102, 0.1)",
                border: "1px solid rgba(255, 51, 102, 0.4)",
                borderRadius: "var(--radius-sm)",
                padding: "10px 14px",
                display: "flex",
                alignItems: "center",
                gap: "10px",
                marginBottom: "16px",
                fontSize: "0.78rem"
              }}>
                <AlertTriangle size={16} color="var(--crimson-tampered)" style={{ flexShrink: 0 }} />
                <div>
                  <strong style={{ color: "var(--crimson-tampered)" }}>Extension Mismatch Detected:</strong>{" "}
                  <span style={{ color: "var(--text-muted)" }}>{fileId.mismatch_details}</span>
                </div>
              </div>
            )}

            {/* YARA Matches Detail */}
            {yara.matches && yara.matches.length > 0 && (
              <div style={{ marginBottom: "16px" }}>
                <div style={{ fontSize: "0.75rem", color: "var(--crimson-tampered)", fontWeight: "700", textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: "8px", display: "flex", alignItems: "center", gap: "6px" }}>
                  <Terminal size={14} />
                  YARA Rule Matches ({yara.matches.length})
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                  {yara.matches.map((match, idx) => (
                    <div key={idx} style={{
                      background: "rgba(255, 51, 102, 0.06)",
                      border: "1px solid rgba(255, 51, 102, 0.2)",
                      borderRadius: "var(--radius-sm)",
                      padding: "10px 14px",
                      display: "flex",
                      alignItems: "flex-start",
                      gap: "10px"
                    }}>
                      <AlertCircle size={14} color="var(--crimson-tampered)" style={{ flexShrink: 0, marginTop: "2px" }} />
                      <div>
                        <div style={{ fontSize: "0.8rem", fontWeight: "700", fontFamily: "var(--font-mono)", color: "var(--crimson-tampered)" }}>{match.rule_name}</div>
                        <div style={{ fontSize: "0.73rem", color: "var(--text-muted)", marginTop: "2px" }}>{match.description}</div>
                        <div style={{ fontSize: "0.68rem", color: "var(--text-dim)", marginTop: "2px" }}>
                          Severity: <strong style={{ color: "var(--amber-pending)" }}>{match.severity}</strong>
                          {match.threat_category && <> · Category: <strong>{match.threat_category}</strong></>}
                          {match.matched_strings_count > 0 && <> · Matched strings: <strong>{match.matched_strings_count}</strong></>}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Structural Anomalies + Suspicious Patterns */}
            {((structural.structural_anomalies?.length > 0) || (structural.suspicious_patterns_found?.length > 0)) && (
              <div style={{ marginBottom: "16px" }}>
                <div style={{ fontSize: "0.75rem", color: "var(--amber-pending)", fontWeight: "700", textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: "8px", display: "flex", alignItems: "center", gap: "6px" }}>
                  <Activity size={14} />
                  Structural & Behavioral Anomalies
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: "4px" }}>
                  {[...(structural.structural_anomalies || []), ...(structural.suspicious_patterns_found || [])].map((anomaly, idx) => (
                    <div key={idx} style={{ fontSize: "0.75rem", color: "var(--text-muted)", display: "flex", alignItems: "flex-start", gap: "6px", padding: "4px 0" }}>
                      <span style={{ color: "var(--amber-pending)", flexShrink: 0 }}>›</span>
                      {anomaly}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Detection Methods Row */}
            <div style={{ marginTop: "8px" }}>
              <div style={{ fontSize: "0.68rem", color: "var(--text-dim)", fontWeight: "700", textTransform: "uppercase", marginBottom: "6px" }}>Detection Methods Applied</div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: "6px" }}>
                {(report.detection_methods_performed || []).map((method, idx) => (
                  <span key={idx} style={{
                    fontSize: "0.65rem",
                    color: "var(--cyan-primary)",
                    background: "rgba(0, 240, 255, 0.08)",
                    border: "1px solid rgba(0, 240, 255, 0.2)",
                    padding: "3px 8px",
                    borderRadius: "var(--radius-full)",
                    fontFamily: "var(--font-mono)"
                  }}>
                    {method}
                  </span>
                ))}
              </div>
            </div>
          </div>
        );
      })()}

      {/* ================================================================ */}
      {/* 4. BLOCKCHAIN SECTION                                            */}
      {/* ================================================================ */}
      <div className="cyber-card" style={{ padding: "24px" }}>
        <div style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          marginBottom: "16px",
          paddingBottom: "12px",
          borderBottom: "1px solid var(--border-subtle)"
        }}>
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <Lock size={18} color="var(--cyan-primary)" />
            <h2 style={{ fontSize: "1.15rem", fontWeight: "800", color: "#fff" }}>
              Blockchain
            </h2>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
            {!walletAccount && (
              <button
                type="button"
                id="connectMetaMaskButton"
                onClick={onConnectWallet}
                className="cyber-btn cyber-btn-outline"
                style={{ padding: "8px 14px", fontSize: "0.82rem" }}
              >
                <Wallet size={14} />
                <span>Connect MetaMask</span>
              </button>
            )}

            <button
              type="button"
              id="registerBlockchainButton"
              onClick={handleRegisterOnBlockchain}
              disabled={isRegisteringOnChain || !hasScanned}
              className="cyber-btn cyber-btn-primary"
              style={{
                padding: "8px 16px",
                fontSize: "0.82rem",
                opacity: !hasScanned ? 0.5 : 1,
                cursor: !hasScanned ? "not-allowed" : "pointer"
              }}
            >
              <Lock size={14} />
              <span>{isRegisteringOnChain ? "Broadcasting to EVM..." : "Register on Blockchain"}</span>
            </button>
          </div>
        </div>

        <div style={{
          background: "rgba(6, 9, 17, 0.7)",
          border: "1px solid var(--border-subtle)",
          borderRadius: "var(--radius-sm)",
          padding: "16px 20px",
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
          gap: "16px"
        }}>
          <div>
            <div style={{ fontSize: "0.72rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700" }}>
              Blockchain Status:
            </div>
            <div style={{
              fontSize: "0.95rem",
              fontWeight: "700",
              color: blockchainStatus.includes("Registered") ? "var(--emerald-verified)" : "var(--text-muted)",
              marginTop: "4px"
            }}>
              {blockchainStatus}
            </div>
          </div>

          <div>
            <div style={{ fontSize: "0.72rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700" }}>
              Transaction Hash:
            </div>
            <div style={{
              fontSize: "0.85rem",
              fontFamily: "var(--font-mono)",
              color: transactionHash !== "Not available" ? "var(--cyan-primary)" : "var(--text-muted)",
              marginTop: "4px",
              wordBreak: "break-all"
            }}>
              {transactionHash !== "Not available" && transactionHash.startsWith("0x") ? (
                <a
                  href={`https://sepolia.etherscan.io/tx/${transactionHash}`}
                  target="_blank"
                  rel="noreferrer"
                  style={{ color: "var(--cyan-primary)", textDecoration: "underline" }}
                >
                  {transactionHash}
                </a>
              ) : (
                transactionHash
              )}
            </div>
          </div>

          <div>
            <div style={{ fontSize: "0.72rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700" }}>
              Blockchain Timestamp:
            </div>
            <div style={{ fontSize: "0.85rem", color: "var(--text-muted)", marginTop: "4px" }}>
              {blockchainTimestamp}
            </div>
          </div>
        </div>
      </div>

      {/* ================================================================ */}
      {/* 5. EVIDENCE VERIFICATION SECTION                                 */}
      {/* ================================================================ */}
      <div className="cyber-card" style={{ padding: "24px" }}>
        <div style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          marginBottom: "16px",
          paddingBottom: "12px",
          borderBottom: "1px solid var(--border-subtle)"
        }}>
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <Shield size={18} color="var(--emerald-verified)" />
            <h2 style={{ fontSize: "1.15rem", fontWeight: "800", color: "#fff" }}>
              Evidence Verification
            </h2>
          </div>

          <button
            type="button"
            id="verifyEvidenceButton"
            onClick={handleVerifyEvidence}
            disabled={isVerifying || (!uploadedCloudRecord && existingRecords.length === 0 && (evidenceIdDisplay === "Not available" || evidenceIdDisplay === "—"))}
            className="cyber-btn cyber-btn-outline"
            style={{
              padding: "8px 16px",
              fontSize: "0.82rem",
              opacity: (!uploadedCloudRecord && existingRecords.length === 0 && (evidenceIdDisplay === "Not available" || evidenceIdDisplay === "—")) ? 0.5 : 1,
              cursor: (!uploadedCloudRecord && existingRecords.length === 0 && (evidenceIdDisplay === "Not available" || evidenceIdDisplay === "—")) ? "not-allowed" : "pointer"
            }}
          >
            <ShieldCheck size={14} color="var(--emerald-verified)" />
            <span>{isVerifying ? "Verifying..." : "Verify Evidence"}</span>
          </button>
        </div>

        <div style={{
          background: "rgba(6, 9, 17, 0.7)",
          border: "1px solid var(--border-subtle)",
          borderRadius: "var(--radius-sm)",
          padding: "16px 20px"
        }}>
          <div style={{ fontSize: "0.72rem", color: "var(--text-dim)", textTransform: "uppercase", fontWeight: "700", marginBottom: "4px" }}>
            Verification Result:
          </div>
          <div style={{
            fontSize: "0.95rem",
            fontWeight: "700",
            color: verificationResult.startsWith("Verified:")
              ? "var(--emerald-verified)"
              : verificationResult.includes("Failed") || verificationResult.startsWith("TAMPERED")
              ? "var(--crimson-tampered)"
              : verificationResult.startsWith("Unverified")
              ? "var(--amber-pending)"
              : "var(--text-muted)"
          }}>
            {verificationResult}
          </div>
        </div>
      </div>
    </div>
  );
}
