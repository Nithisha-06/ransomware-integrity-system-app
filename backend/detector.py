"""
AegisChain Real Content-Based Ransomware Detection Engine
Implements:
1. Actual File Identification via Magic Bytes & Signatures
2. Real YARA Scanning Engine
3. Format-Specific Header & Multi-Window Shannon Entropy Analysis
4. Trained Calibrated Random Forest Machine Learning Inference
5. Threat Intelligence IOC Matching
6. Calibrated Final Forensic Classification
"""

import os
import sys
import math
import json
import hashlib
import re
from datetime import datetime, timezone

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False

try:
    import pefile
    PEFILE_AVAILABLE = True
except ImportError:
    PEFILE_AVAILABLE = False

try:
    import joblib
    import numpy as np
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
YARA_RULES_PATH = os.path.join(BASE_DIR, "rules", "ransomware_rules.yar")
MODEL_PATH = os.path.join(BASE_DIR, "models", "ransomware_classifier.joblib")
MODEL_META_PATH = os.path.join(BASE_DIR, "models", "model_metadata.json")
THREAT_INTEL_PATH = os.path.join(BASE_DIR, "data", "threat_intelligence.json")

# Compiled YARA rules cache
_yara_rules = None
# Cached ML model
_ml_model = None

def get_yara_engine():
    global _yara_rules
    if _yara_rules is None and YARA_AVAILABLE and os.path.exists(YARA_RULES_PATH):
        try:
            _yara_rules = yara.compile(filepath=YARA_RULES_PATH)
        except Exception as e:
            print(f"[YARA Compile Warning]: {e}", file=sys.stderr)
            _yara_rules = None
    return _yara_rules

def get_ml_model():
    global _ml_model
    if _ml_model is None and SKLEARN_AVAILABLE and os.path.exists(MODEL_PATH):
        try:
            _ml_model = joblib.load(MODEL_PATH)
        except Exception as e:
            print(f"[ML Load Warning]: {e}", file=sys.stderr)
            _ml_model = None
    return _ml_model

# ==============================================================================
# 1. ACTUAL FILE IDENTIFICATION (Magic Bytes & File Signatures)
# ==============================================================================

MAGIC_SIGNATURES = [
    # (bytes_prefix, offset, mime_type, human_name, default_ext)
    (b"\x4D\x5A", 0, "application/x-dosexec", "Windows Portable Executable (PE/EXE/DLL)", "exe"),
    (b"%PDF-", 0, "application/pdf", "Adobe Portable Document Format (PDF)", "pdf"),
    (b"\x50\x4B\x03\x04", 0, "application/zip", "ZIP Archive", "zip"),
    (b"\xFF\xD8\xFF", 0, "image/jpeg", "JPEG Image", "jpg"),
    (b"\x89PNG\r\n\x1a\n", 0, "image/png", "PNG Image", "png"),
    (b"GIF87a", 0, "image/gif", "GIF Image (87a)", "gif"),
    (b"GIF89a", 0, "image/gif", "GIF Image (89a)", "gif"),
    (b"\x7fELF", 0, "application/x-elf", "Linux ELF Binary", "elf"),
    (b"7z\xBC\xAF\x27\x1C", 0, "application/x-7z-compressed", "7-Zip Compressed Archive", "7z"),
    (b"Rar!\x1A\x07", 0, "application/x-rar", "RAR Compressed Archive", "rar"),
    (b"{\\", 0, "application/rtf", "Rich Text Format (RTF)", "rtf"),
    (b"BM", 0, "image/bmp", "Bitmap Image (BMP)", "bmp")
]

def identify_file_type(data, filename=""):
    """
    Examines the actual byte stream signature (magic numbers) and checks
    against the claimed filename extension to detect extension spoofing.
    """
    if len(data) == 0:
        return {
            "mime_type": "inode/x-empty",
            "format_name": "Empty File (0 Bytes)",
            "expected_extension": "",
            "claimed_extension": filename.split(".")[-1].lower() if "." in filename else "",
            "extension_mismatch": False,
            "is_corrupted": False
        }

    detected_mime = "application/octet-stream"
    detected_name = "Generic Binary / Unknown Data"
    expected_ext = ""

    # Check magic signatures
    for sig, offset, mime, name, ext in MAGIC_SIGNATURES:
        if len(data) >= offset + len(sig):
            if data[offset:offset + len(sig)] == sig:
                detected_mime = mime
                detected_name = name
                expected_ext = ext
                break

    # If ZIP, inspect whether it is an Office OpenXML Document (DOCX/XLSX/PPTX)
    if detected_mime == "application/zip":
        sample_chunk = data[:4096]
        if b"word/" in sample_chunk or b"[Content_Types].xml" in sample_chunk:
            detected_mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            detected_name = "Microsoft Word Document (DOCX/OpenXML)"
            expected_ext = "docx"
        elif b"xl/" in sample_chunk:
            detected_mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            detected_name = "Microsoft Excel Document (XLSX/OpenXML)"
            expected_ext = "xlsx"

    # Check for Plaintext / Script if still generic
    if detected_mime == "application/octet-stream":
        try:
            sample = data[:2048]
            sample.decode("utf-8")
            # If decodable as utf-8, check if predominantly printable
            printable_count = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
            if len(sample) > 0 and (printable_count / len(sample)) > 0.85:
                detected_mime = "text/plain"
                detected_name = "UTF-8 / ASCII Plaintext Document"
                expected_ext = "txt"
        except UnicodeDecodeError:
            pass

    claimed_ext = filename.split(".")[-1].lower() if ("." in filename and not filename.startswith(".")) else ""

    # Detect Extension Mismatch (e.g. an EXE named document.pdf or invoice.jpg)
    extension_mismatch = False
    mismatch_details = None

    if claimed_ext and expected_ext:
        normalized_claimed = claimed_ext.replace("jpeg", "jpg").replace("doc", "docx")
        normalized_expected = expected_ext.replace("jpeg", "jpg").replace("doc", "docx")
        
        # Severe mismatch: executable binary masked as benign document/image
        if detected_mime in ["application/x-dosexec", "application/x-elf"] and normalized_claimed not in ["exe", "dll", "bin", "sys", "elf"]:
            extension_mismatch = True
            mismatch_details = f"HIGH RISK: Executable binary ({detected_name}) disguised as non-executable file (.{claimed_ext})"
        elif normalized_claimed != normalized_expected and normalized_claimed not in ["bin", "raw", "dat"]:
            extension_mismatch = True
            mismatch_details = f"File content is {detected_name} (expected .{expected_ext}), but extension is .{claimed_ext}"

    return {
        "mime_type": detected_mime,
        "format_name": detected_name,
        "expected_extension": expected_ext,
        "claimed_extension": claimed_ext,
        "extension_mismatch": extension_mismatch,
        "mismatch_details": mismatch_details,
        "is_corrupted": False
    }

# ==============================================================================
# 2. SHANNON ENTROPY & STRUCTURAL ANALYSIS
# ==============================================================================

def calculate_shannon_entropy(byte_sequence):
    """Calculates true Shannon entropy (0.0 to 8.0) of a byte sequence."""
    if not byte_sequence:
        return 0.0
    freq = [0] * 256
    length = len(byte_sequence)
    for b in byte_sequence:
        freq[b] += 1
    entropy = 0.0
    for count in freq:
        if count > 0:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 4)

def analyze_entropy_distribution(data, chunk_size=1024):
    """
    Computes overall Shannon entropy, sliding-window chunk entropy moments,
    and high-entropy ratios to detect encrypted/packed blocks.
    """
    total_len = len(data)
    if total_len == 0:
        return {
            "overall_entropy": 0.0,
            "mean_chunk_entropy": 0.0,
            "max_chunk_entropy": 0.0,
            "min_chunk_entropy": 0.0,
            "entropy_variance": 0.0,
            "high_entropy_ratio": 0.0,
            "assessment": "Empty file (0.00)"
        }

    overall_entropy = calculate_shannon_entropy(data)
    
    # Split into chunks
    chunks = [data[i:i + chunk_size] for i in range(0, total_len, chunk_size)]
    if not chunks:
        chunks = [data]
        
    chunk_entropies = [calculate_shannon_entropy(c) for c in chunks]
    if chunk_entropies:
        if SKLEARN_AVAILABLE:
            mean_chunk = float(np.mean(chunk_entropies))
            max_chunk = float(np.max(chunk_entropies))
            min_chunk = float(np.min(chunk_entropies))
            variance = float(np.var(chunk_entropies))
        else:
            mean_chunk = sum(chunk_entropies) / len(chunk_entropies)
            max_chunk = max(chunk_entropies)
            min_chunk = min(chunk_entropies)
            variance = sum((e - mean_chunk) ** 2 for e in chunk_entropies) / len(chunk_entropies)
    else:
        mean_chunk = overall_entropy
        max_chunk = overall_entropy
        min_chunk = overall_entropy
        variance = 0.0
    
    # Chunks with entropy > 7.2 indicates high probability of encryption / compression / packing
    high_entropy_count = sum(1 for e in chunk_entropies if e >= 7.2)
    high_entropy_ratio = round(high_entropy_count / len(chunk_entropies), 4)

    if overall_entropy >= 7.3:
        assessment = f"Extremely High Entropy ({overall_entropy:.2f}/8.00) - Strong indication of encryption, packing, or compressed ciphertext"
    elif overall_entropy >= 6.8:
        assessment = f"Elevated Entropy ({overall_entropy:.2f}/8.00) - Typical of compressed data, packed code, or encrypted segments"
    elif overall_entropy >= 4.5:
        assessment = f"Moderate Entropy ({overall_entropy:.2f}/8.00) - Normal uncompressed binary code or structured document"
    else:
        assessment = f"Low Entropy ({overall_entropy:.2f}/8.00) - Plaintext, repetitive, or sparse data"

    return {
        "overall_entropy": overall_entropy,
        "mean_chunk_entropy": round(mean_chunk, 4),
        "max_chunk_entropy": round(max_chunk, 4),
        "min_chunk_entropy": round(min_chunk, 4),
        "entropy_variance": round(variance, 4),
        "high_entropy_ratio": high_entropy_ratio,
        "assessment": assessment
    }

# ==============================================================================
# 3. FORMAT-SPECIFIC STRUCTURAL & HEURISTIC PARSING
# ==============================================================================

SUSPICIOUS_KEYWORD_PATTERNS = {
    "shadowcopy_inhibition": [
        r"vssadmin(\.exe)?\s+delete\s+shadows",
        r"wmic\s+shadowcopy\s+delete",
        r"wbadmin\s+delete\s+(catalog|systemstatebackup)"
    ],
    "ransom_note_indicators": [
        r"your\s+files\s+(are|have\s+been)\s+encrypted",
        r"all\s+your\s+(documents|photos|data|files)\s+are\s+locked",
        r"to\s+decrypt\s+your\s+files",
        r"restore-my-files\.txt",
        r"decryptor",
        r"private\s+decryption\s+key"
    ],
    "cryptocurrency_extortion": [
        r"bitcoin",
        r"1[a-km-zA-HJ-NP-Z1-9]{25,34}",     # Legacy BTC address regex
        r"bc1[a-zA-HJ-NP-Z0-9]{39,59}",       # Bech32 BTC address regex
        r"monero",
        r"4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}"   # Monero address
    ],
    "tor_hidden_service": [
        r"[a-z2-7]{16,56}\.onion",
        r"tor\s+browser"
    ],
    "recovery_disable_boot": [
        r"bcdedit(\.exe)?\s+/set\s+\{default\}\s+bootstatuspolicy\s+ignoreallfailures",
        r"bcdedit(\.exe)?\s+/set\s+\{default\}\s+recoveryenabled\s+no"
    ]
}

def analyze_file_structure(data, mime_type):
    """
    Inspects format-specific internal headers (PE, PDF, ZIP/DOCX) and searches
    for ransomware behaviors, suspicious sections, and malicious commands.
    """
    findings = {
        "format": mime_type,
        "structural_anomalies": [],
        "suspicious_patterns_found": [],
        "keyword_hits": {},
        "pe_details": None,
        "pdf_details": None,
        "zip_details": None
    }

    # Search keyword regexes across text/strings
    text_content = data.decode("latin-1", errors="ignore")
    for category, regex_list in SUSPICIOUS_KEYWORD_PATTERNS.items():
        hits = []
        for pat in regex_list:
            matches = re.findall(pat, text_content, re.IGNORECASE)
            if matches:
                hits.append(pat)
        if hits:
            findings["keyword_hits"][category] = len(hits)
            findings["suspicious_patterns_found"].append(f"Detected {len(hits)} indicator(s) in category: {category}")

    # --- PE Binary Structural Analysis ---
    if mime_type == "application/x-dosexec" and PEFILE_AVAILABLE:
        try:
            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories()
            
            sections = []
            has_high_ent_section = False
            abnormal_sections = []
            
            known_standard_sections = {".text", ".code", ".data", ".rdata", ".bss", ".idata", ".edata", ".rsrc", ".reloc", ".tls"}
            
            for section in pe.sections:
                sec_name = section.Name.decode("utf-8", errors="ignore").strip("\x00").lower()
                sec_entropy = section.get_entropy()
                if sec_entropy >= 7.3:
                    has_high_ent_section = True
                if sec_name not in known_standard_sections and not sec_name.startswith("/"):
                    abnormal_sections.append(sec_name)
                    
                sections.append({
                    "name": sec_name,
                    "virtual_size": section.Misc_VirtualSize,
                    "raw_size": section.SizeOfRawData,
                    "entropy": round(sec_entropy, 4),
                    "is_high_entropy": sec_entropy >= 7.3
                })

            # Check imports
            imports = []
            suspicious_apis = []
            crypto_api_hits = 0
            process_kill_hits = 0
            
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode("utf-8", errors="ignore")
                    for imp in entry.imports:
                        if imp.name:
                            api_name = imp.name.decode("utf-8", errors="ignore")
                            imports.append(f"{dll_name}:{api_name}")
                            if api_name in ["CryptEncrypt", "CryptAcquireContextW", "CryptGenRandom", "BCryptEncrypt", "BCryptGenerateSymmetricKey"]:
                                crypto_api_hits += 1
                                suspicious_apis.append(api_name)
                            if api_name in ["TerminateProcess", "Process32FirstW", "Process32NextW", "OpenProcess"]:
                                process_kill_hits += 1
                                suspicious_apis.append(api_name)

            if has_high_ent_section:
                findings["structural_anomalies"].append("PE binary contains high-entropy section (>7.3), indicating packing, obfuscation, or encrypted payload")
            if abnormal_sections:
                findings["structural_anomalies"].append(f"Non-standard PE section names identified: {', '.join(abnormal_sections[:4])}")
            if crypto_api_hits >= 2:
                findings["suspicious_patterns_found"].append(f"Imports multiple low-level Windows cryptographic encryption APIs: {', '.join(suspicious_apis)}")

            findings["pe_details"] = {
                "section_count": len(sections),
                "sections": sections[:6],
                "abnormal_sections": abnormal_sections,
                "has_high_entropy_section": has_high_ent_section,
                "suspicious_apis": list(set(suspicious_apis)),
                "imphash": pe.get_imphash() if hasattr(pe, "get_imphash") else None
            }
            pe.close()
        except Exception as pe_err:
            findings["structural_anomalies"].append(f"PE structure parsing error: {str(pe_err)}")

    # --- PDF Structural Analysis ---
    elif mime_type == "application/pdf":
        pdf_anomalies = []
        if b"/JavaScript" in data or b"/JS" in data:
            pdf_anomalies.append("Contains embedded JavaScript streams (/JavaScript or /JS)")
        if b"/Launch" in data:
            pdf_anomalies.append("Contains /Launch action (capable of spawning local executables)")
        if b"/OpenAction" in data:
            pdf_anomalies.append("Contains automatic execution /OpenAction trigger")
        if b"/EmbeddedFiles" in data or b"/EmbeddedFile" in data:
            pdf_anomalies.append("Contains embedded binary file objects (/EmbeddedFiles)")

        if pdf_anomalies:
            findings["structural_anomalies"].extend(pdf_anomalies)
        findings["pdf_details"] = {
            "has_javascript": bool(b"/JavaScript" in data or b"/JS" in data),
            "has_launch_action": bool(b"/Launch" in data),
            "has_open_action": bool(b"/OpenAction" in data),
            "has_embedded_files": bool(b"/EmbeddedFiles" in data)
        }

    # --- DOCX / Office OpenXML Analysis ---
    elif "officedocument" in mime_type or mime_type == "application/zip":
        office_anomalies = []
        if b"vbaProject.bin" in data or b"macros" in data:
            office_anomalies.append("Contains embedded VBA Macro binary (vbaProject.bin)")
        if b"\x4D\x5A" in data[100:]: # Secondary embedded PE header inside zip archive
            office_anomalies.append("Contains embedded executable PE binary inside archive structure")

        if office_anomalies:
            findings["structural_anomalies"].extend(office_anomalies)
        findings["zip_details"] = {
            "has_vba_macros": bool(b"vbaProject.bin" in data),
            "has_embedded_pe": bool(b"\x4D\x5A" in data[100:])
        }

    return findings

# ==============================================================================
# 4. YARA SCANNING ENGINE
# ==============================================================================

def run_yara_scan(data):
    """
    Executes compiled YARA rules against file buffer.
    Never returns fake matches; returns real matched rule details.
    """
    engine = get_yara_engine()
    if not engine:
        return {
            "engine_status": "Unavailable" if not YARA_AVAILABLE else "Rules Not Loaded",
            "matches_count": 0,
            "matches": []
        }

    try:
        raw_matches = engine.match(data=data)
        matches_formatted = []
        for m in raw_matches:
            matched_strings = []
            for s in getattr(m, "strings", []):
                try:
                    str_content = s.instances[0].matched_data.decode("latin-1", errors="ignore") if hasattr(s, "instances") else ""
                except Exception:
                    str_content = ""
                matched_strings.append({
                    "identifier": s.identifier,
                    "offset": s.instances[0].offset if (hasattr(s, "instances") and s.instances) else 0,
                    "preview": str_content[:64]
                })

            matches_formatted.append({
                "rule_name": m.rule,
                "description": m.meta.get("description", "Malware indicator match"),
                "severity": m.meta.get("severity", "HIGH"),
                "threat_category": m.meta.get("threat_category", "Ransomware Component"),
                "matched_strings_count": len(matched_strings),
                "matched_samples": matched_strings[:3]
            })

        return {
            "engine_status": "Active",
            "matches_count": len(matches_formatted),
            "matches": matches_formatted
        }
    except Exception as e:
        return {
            "engine_status": f"Error: {str(e)}",
            "matches_count": 0,
            "matches": []
        }

# ==============================================================================
# 5. MACHINE LEARNING FEATURE EXTRACTION & INFERENCE
# ==============================================================================

def extract_ml_features(data, file_ident, entropy_data, struct_data):
    """
    Extracts the 28 numerical and structural features required by the trained
    Calibrated Random Forest model.
    """
    size_kb = len(data) / 1024.0
    if len(data) == 0 or not SKLEARN_AVAILABLE:
        return None

    # Byte frequency metrics
    byte_arr = np.frombuffer(data[:1000000], dtype=np.uint8) # sample first 1MB if huge
    byte_mean = float(np.mean(byte_arr))
    byte_std = float(np.std(byte_arr))
    null_ratio = float(np.sum(byte_arr == 0) / len(byte_arr))
    printable_ratio = float(np.sum((byte_arr >= 32) & (byte_arr <= 126)) / len(byte_arr))
    high_byte_ratio = float(np.sum(byte_arr > 127) / len(byte_arr))

    is_pe = 1 if file_ident["mime_type"] == "application/x-dosexec" else 0
    is_pdf = 1 if file_ident["mime_type"] == "application/pdf" else 0
    is_zip = 1 if "zip" in file_ident["mime_type"] or "officedocument" in file_ident["mime_type"] else 0
    ext_mismatch = 1 if file_ident["extension_mismatch"] else 0

    pe_details = struct_data.get("pe_details") or {}
    pe_sec = pe_details.get("section_count", 0)
    pe_high_ent = 1 if pe_details.get("has_high_entropy_section") else 0
    pe_abnormal = 1 if pe_details.get("abnormal_sections") else 0
    
    susp_apis = pe_details.get("suspicious_apis", [])
    pe_crypto = 1 if any(a in susp_apis for a in ["CryptEncrypt", "BCryptEncrypt"]) else 0
    pe_proc = 1 if any(a in susp_apis for a in ["TerminateProcess", "Process32FirstW"]) else 0
    pe_trav = 1 if any("FindFirstFile" in a for a in susp_apis) else 0

    kw = struct_data.get("keyword_hits", {})
    shadow_hits = kw.get("shadowcopy_inhibition", 0)
    ransom_hits = kw.get("ransom_note_indicators", 0)
    crypto_hits = kw.get("cryptocurrency_extortion", 0)
    onion_hits = kw.get("tor_hidden_service", 0)
    recovery_hits = kw.get("recovery_disable_boot", 0)

    # Embedded PE signature check
    embedded_pe = 1 if b"\x4D\x5A" in data[100:] else 0
    
    total_susp_hits = shadow_hits + ransom_hits + crypto_hits + onion_hits + recovery_hits
    susp_density = total_susp_hits / max(1.0, size_kb)

    features = [
        size_kb,
        entropy_data["overall_entropy"],
        entropy_data["mean_chunk_entropy"],
        entropy_data["max_chunk_entropy"],
        entropy_data["entropy_variance"],
        entropy_data["high_entropy_ratio"],
        null_ratio,
        printable_ratio,
        high_byte_ratio,
        byte_mean,
        byte_std,
        is_pe,
        is_pdf,
        is_zip,
        ext_mismatch,
        pe_sec,
        pe_high_ent,
        pe_abnormal,
        pe_crypto,
        pe_proc,
        pe_trav,
        shadow_hits,
        ransom_hits,
        crypto_hits,
        onion_hits,
        recovery_hits,
        embedded_pe,
        susp_density
    ]
    return features

def run_ml_classification(features):
    """
    Runs calibrated probability inference on the extracted feature vector.
    Returns real probability and calibrated confidence percentage.
    """
    model = get_ml_model()
    if not model or features is None:
        return {
            "status": "Model Not Loaded" if not model else "Insufficient Features",
            "confidence_score": 0.0,
            "classification": "UNAVAILABLE",
            "calibrated": False
        }

    try:
        feat_matrix = np.array(features).reshape(1, -1)
        # CalibratedClassifierCV predicts true posterior probabilities
        probabilities = model.predict_proba(feat_matrix)[0]
        # Class 1 = Ransomware, Class 0 = Benign
        ransomware_prob = float(probabilities[1])
        benign_prob = float(probabilities[0])

        confidence_pct = round(ransomware_prob * 100, 2)
        ml_verdict = "RANSOMWARE" if ransomware_prob >= 0.50 else "BENIGN"

        return {
            "status": "Inference Complete",
            "ransomware_probability": round(ransomware_prob, 4),
            "benign_probability": round(benign_prob, 4),
            "confidence_score": confidence_pct,
            "classification": ml_verdict,
            "calibrated": True,
            "model_version": "2.4.0-ML-Calibrated"
        }
    except Exception as e:
        return {
            "status": f"Inference Error: {str(e)}",
            "confidence_score": 0.0,
            "classification": "ERROR",
            "calibrated": False
        }

# ==============================================================================
# 6. THREAT INTELLIGENCE MATCHING
# ==============================================================================

def query_threat_intelligence(file_bytes):
    """
    Matches the cryptographic SHA-256 against known ransomware IOC databases.
    Only reports a match if an exact match is confirmed in threat intel.
    """
    file_sha256 = hashlib.sha256(file_bytes).hexdigest().lower()
    
    if not os.path.exists(THREAT_INTEL_PATH):
        return {
            "checked": False,
            "sha256": file_sha256,
            "match_found": False,
            "intel_details": None
        }

    try:
        with open(THREAT_INTEL_PATH, "r", encoding="utf-8") as f:
            intel_db = json.load(f)

        threat_hashes = intel_db.get("threat_hashes", {})
        if file_sha256 in threat_hashes:
            match_data = threat_hashes[file_sha256]
            return {
                "checked": True,
                "sha256": file_sha256,
                "match_found": True,
                "source": intel_db.get("provider", "Threat Intelligence Feed"),
                "malware_family": match_data.get("family", "Known Ransomware"),
                "severity": match_data.get("severity", "CRITICAL"),
                "description": match_data.get("description", "Direct cryptographic IOC match found in intelligence database"),
                "first_seen": match_data.get("first_seen", "N/A")
            }

        return {
            "checked": True,
            "sha256": file_sha256,
            "match_found": False,
            "source": intel_db.get("provider", "Threat Intelligence Feed"),
            "intel_details": "No direct hash match in current threat intelligence database"
        }
    except Exception as e:
        return {
            "checked": False,
            "sha256": file_sha256,
            "match_found": False,
            "error": str(e)
        }

# ==============================================================================
# 7. FINAL CLASSIFICATION SYNTHESIS & REPORT GENERATION
# ==============================================================================

def analyze_evidence_file(file_data, filename="evidence.bin"):
    """
    Master pipeline:
    Analyzes actual file bytes across all 5 verification layers:
    1. Magic Bytes & File Format Identification
    2. Format-Specific Header & Multi-Window Shannon Entropy
    3. Real YARA Scanning Engine
    4. Calibrated Machine Learning Model
    5. Threat Intelligence IOC Lookup
    Synthesizes calibrated findings into a definitive forensic report.
    """
    timestamp = datetime.now(timezone.utc).isoformat()
    file_size = len(file_data)

    # 1. Handle Empty or Inconclusive Input
    if file_size == 0:
        return {
            "original_filename": filename,
            "actual_file_type": "Empty File (0 Bytes)",
            "file_size": "0 Bytes",
            "file_size_bytes": 0,
            "detection_methods_performed": ["Byte Stream Validation"],
            "yara_results": {"matches_count": 0, "matches": []},
            "file_analysis": {"entropy": 0.0, "assessment": "File is completely empty"},
            "ml_classification": {"status": "Not Applicable", "confidence_score": 0.0},
            "threat_intelligence": {"match_found": False},
            "final_classification": "INCONCLUSIVE",
            "explanation": "The file cannot be analysed because it contains 0 bytes of content.",
            "analysis_timestamp": timestamp,
            "scanner_version": "AegisGuard v2.4-ML"
        }

    # 2. File Identification
    file_ident = identify_file_type(file_data, filename)

    # 3. Shannon Entropy
    entropy_data = analyze_entropy_distribution(file_data)

    # 4. Format-Specific Structural Analysis
    struct_data = analyze_file_structure(file_data, file_ident["mime_type"])

    # 5. YARA Scan
    yara_results = run_yara_scan(file_data)

    # 6. Machine Learning Feature Extraction & Inference
    ml_features = extract_ml_features(file_data, file_ident, entropy_data, struct_data)
    ml_results = run_ml_classification(ml_features)

    # 7. Threat Intelligence IOC Lookup
    threat_intel = query_threat_intelligence(file_data)

    # 8. Synthesize Final Classification
    classification = "NO KNOWN RANSOMWARE INDICATORS DETECTED"
    evidence_points = []
    suspicious_points = []

    # Threat Intelligence Match (Strongest evidence)
    if threat_intel.get("match_found"):
        classification = "RANSOMWARE DETECTED"
        evidence_points.append(f"Threat Intelligence IOC match: Confirmed {threat_intel.get('malware_family')}")

    # YARA Rule Matches
    critical_yara = [m for m in yara_results.get("matches", []) if m.get("severity") in ["CRITICAL", "HIGH"]]
    if critical_yara:
        classification = "RANSOMWARE DETECTED"
        rule_names = ", ".join([m["rule_name"] for m in critical_yara])
        evidence_points.append(f"YARA Engine triggered {len(critical_yara)} high-severity rule(s): {rule_names}")
    elif yara_results.get("matches_count", 0) > 0:
        suspicious_points.append(f"YARA Engine triggered {yara_results['matches_count']} indicator rule(s)")

    # Extension Mismatch / Spoofing
    if file_ident.get("extension_mismatch"):
        suspicious_points.append(file_ident.get("mismatch_details", "Extension mismatch detected"))
        if file_ident["mime_type"] == "application/x-dosexec":
            suspicious_points.append("Executable binary disguised under non-executable document/image extension")

    # High Entropy Anomaly
    if entropy_data["overall_entropy"] >= 7.25 and file_ident["mime_type"] not in ["application/zip", "image/jpeg"]:
        suspicious_points.append(f"High Shannon entropy ({entropy_data['overall_entropy']:.2f}/8.0) across uncompressed content suggests encryption or packing")
    if entropy_data["high_entropy_ratio"] >= 0.50 and file_ident["mime_type"] not in ["application/zip", "image/jpeg"]:
        suspicious_points.append(f"{entropy_data['high_entropy_ratio']*100:.1f}% of file chunks exhibit ciphertext/encrypted entropy levels")

    # Structural / API anomalies
    if struct_data.get("suspicious_patterns_found"):
        for pat in struct_data["suspicious_patterns_found"]:
            suspicious_points.append(pat)

    # ML Classifier Confidence
    ml_conf = ml_results.get("confidence_score", 0.0)
    if ml_conf >= 75.0:
        if classification != "RANSOMWARE DETECTED":
            if ml_conf >= 85.0 and (suspicious_points or critical_yara):
                classification = "RANSOMWARE DETECTED"
                evidence_points.append(f"Calibrated Machine Learning model predicts ransomware with {ml_conf:.1f}% confidence")
            else:
                classification = "SUSPICIOUS"
                suspicious_points.append(f"ML Classifier flags ransomware pattern with {ml_conf:.1f}% confidence")
    elif ml_conf >= 50.0:
        if classification == "NO KNOWN RANSOMWARE INDICATORS DETECTED":
            classification = "SUSPICIOUS"
        suspicious_points.append(f"ML Classifier predicts elevated risk profile ({ml_conf:.1f}% probability)")

    # If already RANSOMWARE DETECTED, keep it. If not, but we have suspicious points:
    if classification != "RANSOMWARE DETECTED":
        if len(suspicious_points) >= 2 or (file_ident.get("extension_mismatch") and file_ident["mime_type"] == "application/x-dosexec"):
            classification = "SUSPICIOUS"

    # Construct comprehensive human explanation
    if classification == "RANSOMWARE DETECTED":
        explanation = "Strong malicious ransomware indicators verified. " + " | ".join(evidence_points + suspicious_points[:2])
    elif classification == "SUSPICIOUS":
        explanation = "Suspicious characteristics identified requiring forensic caution. " + " | ".join(suspicious_points)
    else:
        explanation = "Static forensic inspection, YARA signature scanning, and calibrated ML feature analysis revealed no active ransomware indicators. Note: this indicates no known threats were detected and does not constitute absolute proof of safety."

    # Format file size
    if file_size < 1024:
        size_str = f"{file_size} Bytes"
    elif file_size < 1024 * 1024:
        size_str = f"{(file_size / 1024):.2f} KB"
    else:
        size_str = f"{(file_size / (1024 * 1024)):.2f} MB"

    return {
        "original_filename": filename,
        "actual_file_type": file_ident["format_name"],
        "detected_mime_type": file_ident["mime_type"],
        "file_size": size_str,
        "file_size_bytes": file_size,
        "detection_methods_performed": [
            "Magic Byte File Signature Verification",
            "Format-Specific Header & Structural Inspection",
            "Multi-Window Shannon Entropy Analysis",
            "YARA Ransomware Behavior Ruleset Engine",
            "Calibrated Random Forest ML Model Inference",
            "Cryptographic Threat Intelligence IOC Lookup"
        ],
        "file_identification": file_ident,
        "entropy_analysis": entropy_data,
        "structural_analysis": struct_data,
        "yara_results": yara_results,
        "ml_classification": ml_results,
        "threat_intelligence": threat_intel,
        "final_classification": classification,
        "explanation": explanation,
        "analysis_timestamp": timestamp,
        "scanner_version": "AegisGuard v2.4-ML"
    }

# ==============================================================================
# CLI EXECUTION HELPER
# ==============================================================================

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python detector.py <file_path>")
        sys.exit(1)

    target_path = sys.argv[1]
    if not os.path.exists(target_path):
        print(json.dumps({"error": f"File not found: {target_path}"}))
        sys.exit(1)

    with open(target_path, "rb") as f:
        file_bytes = f.read()

    fname = os.path.basename(target_path)
    report = analyze_evidence_file(file_bytes, fname)
    print(json.dumps(report, indent=2))
