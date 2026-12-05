// SPDX-License-Identifier: MIT
pragma solidity 0.8.19;

interface IGroth16CapabilityVerifier202608V1 {
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[33] calldata input
    ) external view returns (bool);
}

interface IAgentRegistry202608V1 {
    function resolveDID(
        string calldata DID
    ) external view returns (
        address controller,
        bytes32 messageKeyHash,
        bool active,
        uint64 messageKeyVersion
    );
}

/// @notice Policy-bound Groth16 capability admission for anchor-protocol-2026.08-v1.
/// @dev New deployment only. The verifier must be generated from the final reviewed
///      zkey after the circuit-specific multi-party Phase 2 ceremony.
contract CapabilityAdmission202608V1 {
    string public constant PROTOCOL_VERSION = "anchor-protocol-2026.08-v1";
    string public constant SCORE_ENCODING = "anchor-f1-micro-v1";
    string public constant STATEMENT_DOMAIN = "ANCHOR/M1/STATEMENT/v1";
    bytes32 public constant SCORE_ENCODING_HASH = 0xdbc01d137bf3978b17cc5a55553eb12a7875d0b0edd087d30e86022b22ea2725;

    enum PolicyStatus {
        NONE,
        ACTIVE,
        SUSPENDED,
        REVOKED,
        EXPIRED
    }

    enum AdmissionStatus {
        NONE,
        ACTIVE,
        SUSPENDED,
        REVOKED,
        EXPIRED
    }

    struct Statement {
        string protocolDomain;
        uint32 chainID;
        string DID;
        bytes32 messageKeyHash;
        bytes32 modelCommitment;
        bytes32 benchmarkRoot;
        bytes32 evaluatorVersion;
        uint32 threshold;
        bytes32 policyID;
        uint64 admissionEpoch;
        string scoreEncoding;
    }

    struct AdmissionPolicy {
        bytes32 benchmarkRoot;
        bytes32 evaluatorVersion;
        uint32 threshold;
        bytes32 scoreEncodingHash;
        uint64 admissionEpoch;
        bytes32 circuitHash;
        bytes32 vkHash;
        bytes32 setupArtifactIDHash;
        uint64 createdAtBlock;
        PolicyStatus status;
    }

    struct AdmissionRecord {
        bytes32 didHash;
        bytes32 messageKeyHash;
        bytes32 modelCommitment;
        bytes32 policyID;
        uint64 admissionEpoch;
        uint64 messageKeyVersion;
        bytes32 statementDigest;
        bytes32 proofDigest;
        bytes32 scoreCommitment;
        bytes32 transcriptDigest;
        bytes32 circuitHash;
        bytes32 vkHash;
        bytes32 setupArtifactIDHash;
        uint64 verifiedAtBlock;
        AdmissionStatus status;
    }

    address public owner;
    address public pendingOwner;
    IGroth16CapabilityVerifier202608V1 public immutable verifier;
    IAgentRegistry202608V1 public immutable agentRegistry;
    uint256 public immutable deploymentChainID;
    bytes32 public immutable protocolDomainHash;
    bytes32 public immutable circuitHash;
    bytes32 public immutable vkHash;
    bytes32 public immutable setupArtifactIDHash;
    bytes32 public immutable verifierCodeHash;
    bytes32 public immutable registryCodeHash;

    mapping(bytes32 => AdmissionPolicy) public policies;
    mapping(bytes32 => AdmissionRecord) public admissions;

    event OwnershipTransferStarted(address indexed currentOwner, address indexed pendingOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event PolicyPublished(
        bytes32 indexed policyID,
        bytes32 benchmarkRoot,
        bytes32 evaluatorVersion,
        uint32 threshold,
        uint64 admissionEpoch,
        bytes32 circuitHash,
        bytes32 vkHash,
        bytes32 setupArtifactIDHash
    );
    event PolicyStatusChanged(
        bytes32 indexed policyID,
        PolicyStatus previousStatus,
        PolicyStatus newStatus
    );
    event Admitted(
        bytes32 indexed admissionKey,
        bytes32 indexed didHash,
        bytes32 indexed policyID,
        uint64 admissionEpoch,
        bytes32 statementDigest,
        bytes32 proofDigest,
        bytes32 scoreCommitment,
        bytes32 transcriptDigest,
        uint64 messageKeyVersion,
        uint64 verifiedAtBlock
    );
    event AdmissionStatusChanged(
        bytes32 indexed admissionKey,
        AdmissionStatus previousStatus,
        AdmissionStatus newStatus
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "owner required");
        _;
    }

    constructor(
        address verifierAddress,
        address registryAddress,
        string memory protocolDomain,
        bytes32 circuitIdentity,
        bytes32 vkIdentity,
        bytes32 setupIdentity
    ) {
        require(verifierAddress != address(0), "verifier is zero");
        require(registryAddress != address(0), "registry is zero");
        require(verifierAddress.code.length > 0, "verifier has no code");
        require(registryAddress.code.length > 0, "registry has no code");
        require(_safeText(bytes(protocolDomain)), "unsafe protocol domain");
        require(circuitIdentity != bytes32(0), "circuit hash is zero");
        require(vkIdentity != bytes32(0), "vk hash is zero");
        require(setupIdentity != bytes32(0), "setup identity is zero");
        require(block.chainid <= type(uint32).max, "chain id exceeds statement width");

        owner = msg.sender;
        verifier = IGroth16CapabilityVerifier202608V1(verifierAddress);
        agentRegistry = IAgentRegistry202608V1(registryAddress);
        deploymentChainID = block.chainid;
        protocolDomainHash = keccak256(bytes(protocolDomain));
        circuitHash = circuitIdentity;
        vkHash = vkIdentity;
        setupArtifactIDHash = setupIdentity;
        verifierCodeHash = verifierAddress.codehash;
        registryCodeHash = registryAddress.codehash;
        emit OwnershipTransferred(address(0), msg.sender);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "new owner is zero");
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "pending owner required");
        address previous = owner;
        owner = msg.sender;
        pendingOwner = address(0);
        emit OwnershipTransferred(previous, msg.sender);
    }

    function publishPolicy(
        bytes32 policyID,
        bytes32 benchmarkRoot,
        bytes32 evaluatorVersion,
        uint32 threshold,
        uint64 admissionEpoch,
        bytes32 policyCircuitHash,
        bytes32 policyVkHash,
        bytes32 policySetupArtifactIDHash
    ) external onlyOwner {
        require(policyID != bytes32(0), "policy id is zero");
        require(benchmarkRoot != bytes32(0), "benchmark root is zero");
        require(evaluatorVersion != bytes32(0), "evaluator version is zero");
        require(threshold <= 1_000_000, "threshold out of range");
        require(admissionEpoch > 0, "epoch is zero");
        require(policyCircuitHash == circuitHash, "circuit mismatch");
        require(policyVkHash == vkHash, "vk mismatch");
        require(policySetupArtifactIDHash == setupArtifactIDHash, "setup mismatch");
        require(policies[policyID].status == PolicyStatus.NONE, "policy exists");

        policies[policyID] = AdmissionPolicy({
            benchmarkRoot: benchmarkRoot,
            evaluatorVersion: evaluatorVersion,
            threshold: threshold,
            scoreEncodingHash: SCORE_ENCODING_HASH,
            admissionEpoch: admissionEpoch,
            circuitHash: policyCircuitHash,
            vkHash: policyVkHash,
            setupArtifactIDHash: policySetupArtifactIDHash,
            createdAtBlock: uint64(block.number),
            status: PolicyStatus.ACTIVE
        });
        emit PolicyPublished(
            policyID,
            benchmarkRoot,
            evaluatorVersion,
            threshold,
            admissionEpoch,
            policyCircuitHash,
            policyVkHash,
            policySetupArtifactIDHash
        );
    }

    function setPolicyStatus(bytes32 policyID, PolicyStatus newStatus) external onlyOwner {
        require(
            newStatus == PolicyStatus.ACTIVE ||
                newStatus == PolicyStatus.SUSPENDED ||
                newStatus == PolicyStatus.REVOKED ||
                newStatus == PolicyStatus.EXPIRED,
            "invalid policy status"
        );
        AdmissionPolicy storage policy = policies[policyID];
        require(policy.status != PolicyStatus.NONE, "unknown policy");
        require(
            policy.status != PolicyStatus.REVOKED &&
                policy.status != PolicyStatus.EXPIRED,
            "terminal policy status"
        );
        PolicyStatus previous = policy.status;
        require(previous != newStatus, "status unchanged");
        policy.status = newStatus;
        emit PolicyStatusChanged(policyID, previous, newStatus);
    }

    function canonicalStatementBytes(Statement calldata s) public pure returns (bytes memory) {
        require(_safeText(bytes(s.protocolDomain)), "unsafe protocolDomain");
        require(_safeText(bytes(s.DID)), "unsafe DID");
        require(keccak256(bytes(s.scoreEncoding)) == keccak256(bytes(SCORE_ENCODING)), "score encoding");
        bytes memory first = abi.encodePacked(
            '{"schemaVersion":"AdmissionStatement/2026.08-v1",',
            '"protocolVersion":"anchor-protocol-2026.08-v1",',
            '"protocolDomain":"', s.protocolDomain, '",',
            '"chainID":', _uintString(s.chainID), ',',
            '"DID":"', s.DID, '",',
            '"messageKeyHash":"', _hex32(s.messageKeyHash), '",'
        );
        bytes memory second = abi.encodePacked(
            '"modelCommitment":"', _hex32(s.modelCommitment), '",',
            '"benchmarkRoot":"', _hex32(s.benchmarkRoot), '",',
            '"evaluatorVersion":"', _hex32(s.evaluatorVersion), '",',
            '"threshold":', _uintString(s.threshold), ',',
            '"policyID":"', _hex32(s.policyID), '",'
        );
        bytes memory third = abi.encodePacked(
            '"admissionEpoch":', _uintString(s.admissionEpoch), ',',
            '"scoreEncoding":"anchor-f1-micro-v1"}'
        );
        return bytes.concat(first, second, third);
    }

    function computeStatementDigest(Statement calldata s) public pure returns (bytes32) {
        return sha256(bytes.concat(bytes(STATEMENT_DOMAIN), hex"00", canonicalStatementBytes(s)));
    }

    function computeAdmissionKey(
        string calldata DID,
        bytes32 messageKeyHash,
        bytes32 policyID,
        uint64 admissionEpoch
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256(bytes(DID)),
                messageKeyHash,
                policyID,
                admissionEpoch
            )
        );
    }

    function admit(
        Statement calldata s,
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[33] calldata input
    ) external {
        uint64 messageKeyVersion = _requireAuthorizedContext(s);
        (bytes32 statementHash, bytes32 proofDigest) = _requireValidProof(
            s,
            a,
            b,
            c,
            input
        );
        _storeAdmission(
            s,
            input,
            statementHash,
            proofDigest,
            messageKeyVersion
        );
    }

    function _requireAuthorizedContext(
        Statement calldata s
    ) private view returns (uint64 messageKeyVersion) {
        require(uint256(s.chainID) == deploymentChainID, "chain mismatch");
        require(s.modelCommitment != bytes32(0), "model commitment is zero");
        require(s.messageKeyHash != bytes32(0), "message key hash is zero");
        require(
            keccak256(bytes(s.protocolDomain)) == protocolDomainHash,
            "protocol domain mismatch"
        );
        require(
            keccak256(bytes(s.scoreEncoding)) == keccak256(bytes(SCORE_ENCODING)),
            "score encoding mismatch"
        );

        (
            address controller,
            bytes32 registeredMessageKeyHash,
            bool registryActive,
            uint64 resolvedMessageKeyVersion
        ) = agentRegistry.resolveDID(s.DID);
        require(registryActive, "DID inactive");
        require(controller == msg.sender, "DID controller required");
        require(
            registeredMessageKeyHash == s.messageKeyHash,
            "message key mismatch"
        );

        AdmissionPolicy storage policy = policies[s.policyID];
        require(policy.status == PolicyStatus.ACTIVE, "policy inactive");
        require(policy.benchmarkRoot == s.benchmarkRoot, "benchmark mismatch");
        require(
            policy.evaluatorVersion == s.evaluatorVersion,
            "evaluator mismatch"
        );
        require(policy.threshold == s.threshold, "threshold mismatch");
        require(policy.admissionEpoch == s.admissionEpoch, "epoch mismatch");
        require(
            policy.scoreEncodingHash == SCORE_ENCODING_HASH,
            "score encoding policy mismatch"
        );
        require(policy.circuitHash == circuitHash, "policy circuit mismatch");
        require(policy.vkHash == vkHash, "policy vk mismatch");
        require(
            policy.setupArtifactIDHash == setupArtifactIDHash,
            "policy setup mismatch"
        );
        return resolvedMessageKeyVersion;
    }

    function _requireValidProof(
        Statement calldata s,
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[33] calldata input
    ) private view returns (bytes32 statementHash, bytes32 proofDigest) {
        statementHash = computeStatementDigest(s);
        _requireLimbs(statementHash, input, 0);
        _requireLimbs(s.modelCommitment, input, 4);
        _requireLimbs(s.benchmarkRoot, input, 8);
        _requireLimbs(s.evaluatorVersion, input, 12);
        _requireLimbs(s.policyID, input, 16);
        _requireLimbs(SCORE_ENCODING_HASH, input, 20);
        require(input[32] == s.threshold, "public threshold mismatch");
        require(verifier.verifyProof(a, b, c, input), "invalid proof");
        proofDigest = keccak256(abi.encode(a, b, c, input));
    }

    function _storeAdmission(
        Statement calldata s,
        uint256[33] calldata input,
        bytes32 statementHash,
        bytes32 proofDigest,
        uint64 messageKeyVersion
    ) private {
        bytes32 admissionKey = computeAdmissionKey(
            s.DID,
            s.messageKeyHash,
            s.policyID,
            s.admissionEpoch
        );
        require(
            admissions[admissionKey].status == AdmissionStatus.NONE,
            "admission exists"
        );

        bytes32 scoreCommitment = _fromLimbs(input, 24);
        bytes32 transcriptDigest = _fromLimbs(input, 28);
        bytes32 didHash = keccak256(bytes(s.DID));
        uint64 verifiedAtBlock = uint64(block.number);

        admissions[admissionKey] = AdmissionRecord({
            didHash: didHash,
            messageKeyHash: s.messageKeyHash,
            modelCommitment: s.modelCommitment,
            policyID: s.policyID,
            admissionEpoch: s.admissionEpoch,
            messageKeyVersion: messageKeyVersion,
            statementDigest: statementHash,
            proofDigest: proofDigest,
            scoreCommitment: scoreCommitment,
            transcriptDigest: transcriptDigest,
            circuitHash: circuitHash,
            vkHash: vkHash,
            setupArtifactIDHash: setupArtifactIDHash,
            verifiedAtBlock: verifiedAtBlock,
            status: AdmissionStatus.ACTIVE
        });

        emit Admitted(
            admissionKey,
            didHash,
            s.policyID,
            s.admissionEpoch,
            statementHash,
            proofDigest,
            scoreCommitment,
            transcriptDigest,
            messageKeyVersion,
            verifiedAtBlock
        );
    }

    function setAdmissionStatus(
        bytes32 admissionKey,
        AdmissionStatus newStatus
    ) external onlyOwner {
        require(
            newStatus == AdmissionStatus.ACTIVE ||
                newStatus == AdmissionStatus.SUSPENDED ||
                newStatus == AdmissionStatus.REVOKED ||
                newStatus == AdmissionStatus.EXPIRED,
            "invalid admission status"
        );
        AdmissionRecord storage record = admissions[admissionKey];
        require(record.status != AdmissionStatus.NONE, "unknown admission");
        require(
            record.status != AdmissionStatus.REVOKED &&
                record.status != AdmissionStatus.EXPIRED,
            "terminal admission status"
        );
        AdmissionStatus previous = record.status;
        require(previous != newStatus, "status unchanged");
        record.status = newStatus;
        emit AdmissionStatusChanged(admissionKey, previous, newStatus);
    }

    function isEligible(
        string calldata DID,
        bytes32 messageKeyHash,
        bytes32 policyID,
        uint64 admissionEpoch
    ) external view returns (bool) {
        bytes32 admissionKey = computeAdmissionKey(
            DID,
            messageKeyHash,
            policyID,
            admissionEpoch
        );
        AdmissionRecord storage record = admissions[admissionKey];
        if (record.status != AdmissionStatus.ACTIVE) return false;
        AdmissionPolicy storage policy = policies[policyID];
        if (policy.status != PolicyStatus.ACTIVE || policy.admissionEpoch != admissionEpoch) {
            return false;
        }
        (
            ,
            bytes32 registeredMessageKeyHash,
            bool registryActive,
            uint64 messageKeyVersion
        ) = agentRegistry.resolveDID(DID);
        return
            registryActive &&
            registeredMessageKeyHash == messageKeyHash &&
            messageKeyVersion == record.messageKeyVersion;
    }

    function _requireLimbs(
        bytes32 value,
        uint256[33] calldata input,
        uint256 offset
    ) private pure {
        uint256 raw = uint256(value);
        for (uint256 i = 0; i < 4; i++) {
            uint256 shift = (3 - i) * 64;
            require(
                input[offset + i] == ((raw >> shift) & type(uint64).max),
                "bytes32 limb mismatch"
            );
        }
    }

    function _fromLimbs(
        uint256[33] calldata input,
        uint256 offset
    ) private pure returns (bytes32) {
        uint256 raw;
        for (uint256 i = 0; i < 4; i++) {
            require(input[offset + i] <= type(uint64).max, "limb range");
            raw |= input[offset + i] << ((3 - i) * 64);
        }
        return bytes32(raw);
    }

    function _safeText(bytes memory value) private pure returns (bool) {
        if (value.length == 0 || value.length > 192) return false;
        for (uint256 i = 0; i < value.length; i++) {
            bytes1 c = value[i];
            bool ok =
                (c >= 0x30 && c <= 0x39) ||
                (c >= 0x41 && c <= 0x5a) ||
                (c >= 0x61 && c <= 0x7a) ||
                c == 0x2d ||
                c == 0x2e ||
                c == 0x2f ||
                c == 0x3a ||
                c == 0x5f;
            if (!ok) return false;
        }
        return true;
    }

    function _uintString(uint256 value) private pure returns (string memory) {
        if (value == 0) return "0";
        uint256 digits;
        uint256 temp = value;
        while (temp != 0) {
            digits++;
            temp /= 10;
        }
        bytes memory buffer = new bytes(digits);
        while (value != 0) {
            digits--;
            buffer[digits] = bytes1(uint8(48 + value % 10));
            value /= 10;
        }
        return string(buffer);
    }

    function _hex32(bytes32 value) private pure returns (string memory) {
        bytes memory out = new bytes(66);
        out[0] = "0";
        out[1] = "x";
        bytes16 alphabet = "0123456789abcdef";
        for (uint256 i = 0; i < 32; i++) {
            uint8 v = uint8(value[i]);
            out[2 + i * 2] = alphabet[v >> 4];
            out[3 + i * 2] = alphabet[v & 0x0f];
        }
        return string(out);
    }
}
