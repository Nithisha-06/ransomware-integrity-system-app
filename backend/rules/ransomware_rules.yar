/*
    AegisChain Forensic Ransomware Detection Ruleset
    Curated detection rules for known ransomware behaviors, ransom notes,
    shadow-copy inhibition, and cryptographic evasion.
*/

rule Ransomware_ShadowCopy_Deletion {
    meta:
        description = "Detects attempts to inhibit system recovery by deleting volume shadow copies"
        author = "AegisChain Digital Forensics"
        severity = "CRITICAL"
        threat_category = "Ransomware Defense Evasion"
    strings:
        $vss1 = "vssadmin" nocase
        $vss2 = "delete shadows" nocase
        $vss3 = "/all /quiet" nocase
        $wmic1 = "wmic shadowcopy delete" nocase
        $wbadmin1 = "wbadmin delete catalog" nocase
        $wbadmin2 = "wbadmin delete systemstatebackup" nocase
    condition:
        ($vss1 and $vss2) or ($vss1 and $vss3) or $wmic1 or ($wbadmin1 or $wbadmin2)
}

rule Ransomware_Anti_Recovery_BootConfig {
    meta:
        description = "Detects modification of Windows Boot Configuration Data to prevent startup recovery"
        author = "AegisChain Digital Forensics"
        severity = "HIGH"
        threat_category = "System Disruption"
    strings:
        $bcd1 = "bcdedit" nocase
        $bcd2 = "bootstatuspolicy ignoreallfailures" nocase
        $bcd3 = "recoveryenabled no" nocase
        $bcd4 = "safeboot minimal" nocase
    condition:
        $bcd1 and ($bcd2 or $bcd3 or $bcd4)
}

rule Ransomware_Ransom_Note_Artifacts {
    meta:
        description = "Identifies standard extortion language, Tor negotiation portals, and crypto ransom demand patterns"
        author = "AegisChain Digital Forensics"
        severity = "CRITICAL"
        threat_category = "Extortion & Data Locking"
    strings:
        $note1 = "your files have been encrypted" nocase
        $note2 = "all your documents, photos, databases" nocase
        $note3 = "to decrypt your files" nocase
        $note4 = "decryptor" nocase
        $note5 = "personal key" nocase
        $tor1 = ".onion" nocase
        $tor2 = "tor browser" nocase
        $btc1 = "bitcoin" nocase
        $btc2 = "monero" nocase
        $restore = "restore your files" nocase
    condition:
        2 of ($note*) and (1 of ($tor*) or 1 of ($btc*) or $restore)
}

rule Ransomware_LockBit_Family {
    meta:
        description = "Detects known LockBit 2.0 / 3.0 (Black) execution artifacts and ransom note headers"
        author = "AegisChain Digital Forensics"
        severity = "CRITICAL"
        threat_category = "Targeted Ransomware"
    strings:
        $lb1 = "Restore-My-Files.txt" nocase
        $lb2 = "LockBit" nocase
        $lb3 = "All your important files are encrypted" nocase
        $lb4 = "http://lockbit" nocase
        $lb5 = "world's fastest ransomware" nocase
    condition:
        2 of ($lb*)
}

rule Ransomware_WannaCry_WanaCrypt {
    meta:
        description = "Detects WannaCry (WanaCrypt0r) artifact strings, embedded encryption keys and dropper components"
        author = "AegisChain Digital Forensics"
        severity = "CRITICAL"
        threat_category = "Targeted Ransomware"
    strings:
        $wc1 = "WanaCrypt0r" nocase
        $wc2 = "WNcry@2ol7" nocase
        $wc3 = "tasksche.exe" nocase
        $wc4 = "00000000.eky" nocase
        $wc5 = "c.wnry" nocase
    condition:
        2 of ($wc*)
}

rule Ransomware_Conti_Ryuk_Family {
    meta:
        description = "Detects Conti and Ryuk ransomware family indicators and mutex/log markers"
        author = "AegisChain Digital Forensics"
        severity = "CRITICAL"
        threat_category = "Targeted Ransomware"
    strings:
        $c1 = "CONTI_LOG.txt" nocase
        $c2 = "readme.txt" nocase
        $c3 = "RyukReadMe.txt" nocase
        $c4 = "HERMES" ascii
        $c5 = "conti_v" nocase
    condition:
        1 of ($c1, $c3, $c5) or ($c2 and $c4)
}

rule Ransomware_Cryptographic_APIs {
    meta:
        description = "Detects Windows CryptoAPI and BCrypt sequence used for unprompted file encryption"
        author = "AegisChain Digital Forensics"
        severity = "MEDIUM"
        threat_category = "Cryptographic Routine"
    strings:
        $api1 = "CryptAcquireContextW" ascii
        $api2 = "CryptGenRandom" ascii
        $api3 = "CryptEncrypt" ascii
        $api4 = "CryptImportKey" ascii
        $api5 = "BCryptEncrypt" ascii
        $api6 = "BCryptGenerateSymmetricKey" ascii
    condition:
        3 of ($api*)
}

rule Ransomware_Service_Termination {
    meta:
        description = "Detects attempts to stop backup, database, and hypervisor services prior to file encryption"
        author = "AegisChain Digital Forensics"
        severity = "HIGH"
        threat_category = "Pre-Encryption Service Disruption"
    strings:
        $net_stop = "net stop" nocase
        $sc_stop  = "sc stop" nocase
        $sql      = "MSSQLSERVER" nocase
        $sql2     = "SQLSERVER" nocase
        $veeam    = "Veeam" nocase
        $vss      = "VSS" nocase
        $backup   = "BackupExec" nocase
    condition:
        ($net_stop or $sc_stop) and (1 of ($sql, $sql2, $veeam, $vss, $backup))
}
