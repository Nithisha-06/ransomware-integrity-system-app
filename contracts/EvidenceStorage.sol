// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title EvidenceStorage
 * @notice Decentralized Evidence Integrity & IPFS Storage Registry on Ethereum Sepolia.
 * @dev Stores forensic evidence metadata, Pinata/IPFS CIDs, and SHA-256 cryptographic hashes.
 */
contract EvidenceStorage {
    struct Evidence {
        string evidenceId;
        string cid;
        string sha256Hash;
        string fileName;
        string metadata;
        uint256 timestamp;
        address registeredBy;
    }

    mapping(string => Evidence) private evidences;

    event EvidenceRegistered(
        string evidenceId,
        string cid,
        string sha256Hash,
        string fileName,
        uint256 timestamp,
        address registeredBy
    );

    /**
     * @notice Registers new forensic evidence with IPFS CID and SHA-256 hash.
     */
    function registerEvidence(
        string memory _evidenceId,
        string memory _cid,
        string memory _sha256Hash,
        string memory _fileName,
        string memory _metadata
    ) public {
        require(bytes(_evidenceId).length > 0, "Evidence ID is required");
        require(bytes(_cid).length > 0, "CID is required");
        require(bytes(_sha256Hash).length > 0, "SHA-256 hash is required");
        require(bytes(_fileName).length > 0, "File name is required");

        evidences[_evidenceId] = Evidence({
            evidenceId: _evidenceId,
            cid: _cid,
            sha256Hash: _sha256Hash,
            fileName: _fileName,
            metadata: _metadata,
            timestamp: block.timestamp,
            registeredBy: msg.sender
        });

        emit EvidenceRegistered(
            _evidenceId,
            _cid,
            _sha256Hash,
            _fileName,
            block.timestamp,
            msg.sender
        );
    }

    /**
     * @notice Retrieves stored evidence record by evidence ID.
     */
    function getEvidence(string memory _evidenceId)
        public
        view
        returns (
            string memory evidenceId,
            string memory cid,
            string memory sha256Hash,
            string memory fileName,
            string memory metadata,
            uint256 timestamp,
            address registeredBy
        )
    {
        Evidence memory e = evidences[_evidenceId];
        require(bytes(e.evidenceId).length > 0, "Evidence not found");

        return (
            e.evidenceId,
            e.cid,
            e.sha256Hash,
            e.fileName,
            e.metadata,
            e.timestamp,
            e.registeredBy
        );
    }
}
