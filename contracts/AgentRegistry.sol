// SPDX-License-Identifier: MIT
pragma solidity 0.8.19;

/// @notice Governance-controlled DID/message-key registry for ANCHOR 2026.08-v1.
/// @dev This contract is a new deployment. It does not mutate or reinterpret
///      legacy AgentRegistry state.
contract AgentRegistry202608V1 {
    string public constant PROTOCOL_VERSION = "anchor-protocol-2026.08-v1";
    enum AgentStatus {
        NONE,
        ACTIVE,
        SUSPENDED,
        REVOKED
    }

    struct AgentRecord {
        string agentID;
        string DID;
        address controller;
        bytes32 messageKeyHash;
        bytes32 capabilityMetadataHash;
        uint64 registryVersion;
        uint64 messageKeyVersion;
        uint64 registeredAtBlock;
        uint64 updatedAtBlock;
        AgentStatus status;
    }

    address public owner;
    address public pendingOwner;
    uint256 public agentCount;

    mapping(bytes32 => AgentRecord) private recordsByDIDHash;
    mapping(bytes32 => bytes32) private didHashByAgentIDHash;

    event OwnershipTransferStarted(address indexed currentOwner, address indexed pendingOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event AgentRegistered(
        bytes32 indexed didHash,
        bytes32 indexed agentIDHash,
        string DID,
        string agentID,
        address controller,
        bytes32 messageKeyHash,
        uint64 registryVersion
    );
    event AgentControllerChanged(
        bytes32 indexed didHash,
        address indexed previousController,
        address indexed newController,
        uint64 registryVersion
    );
    event AgentMessageKeyRotated(
        bytes32 indexed didHash,
        bytes32 indexed previousMessageKeyHash,
        bytes32 indexed newMessageKeyHash,
        uint64 registryVersion
    );
    event AgentStatusChanged(
        bytes32 indexed didHash,
        AgentStatus previousStatus,
        AgentStatus newStatus,
        uint64 registryVersion
    );
    event AgentCapabilityMetadataChanged(
        bytes32 indexed didHash,
        bytes32 capabilityMetadataHash,
        uint64 registryVersion
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "owner required");
        _;
    }

    constructor() {
        owner = msg.sender;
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

    function registerAgent(
        string calldata agentID,
        string calldata DID,
        address controller,
        bytes32 messageKeyHash,
        bytes32 capabilityMetadataHash
    ) external onlyOwner returns (bytes32 didHash) {
        require(_safeText(bytes(agentID)), "unsafe agentID");
        require(_safeText(bytes(DID)), "unsafe DID");
        require(controller != address(0), "controller is zero");
        require(messageKeyHash != bytes32(0), "message key hash is zero");

        didHash = keccak256(bytes(DID));
        bytes32 agentIDHash = keccak256(bytes(agentID));
        require(recordsByDIDHash[didHash].status == AgentStatus.NONE, "DID exists");
        require(didHashByAgentIDHash[agentIDHash] == bytes32(0), "agentID exists");

        recordsByDIDHash[didHash] = AgentRecord({
            agentID: agentID,
            DID: DID,
            controller: controller,
            messageKeyHash: messageKeyHash,
            capabilityMetadataHash: capabilityMetadataHash,
            registryVersion: 1,
            messageKeyVersion: 1,
            registeredAtBlock: uint64(block.number),
            updatedAtBlock: uint64(block.number),
            status: AgentStatus.ACTIVE
        });
        didHashByAgentIDHash[agentIDHash] = didHash;
        agentCount += 1;
        emit AgentRegistered(
            didHash,
            agentIDHash,
            DID,
            agentID,
            controller,
            messageKeyHash,
            1
        );
    }

    function changeController(string calldata DID, address newController) external {
        bytes32 didHash = keccak256(bytes(DID));
        AgentRecord storage record = recordsByDIDHash[didHash];
        require(record.status != AgentStatus.NONE, "unknown DID");
        require(msg.sender == record.controller || msg.sender == owner, "controller or owner required");
        require(newController != address(0), "new controller is zero");
        address previous = record.controller;
        record.controller = newController;
        _bump(record);
        emit AgentControllerChanged(didHash, previous, newController, record.registryVersion);
    }

    function rotateMessageKey(string calldata DID, bytes32 newMessageKeyHash) external {
        bytes32 didHash = keccak256(bytes(DID));
        AgentRecord storage record = recordsByDIDHash[didHash];
        require(record.status == AgentStatus.ACTIVE, "agent not active");
        require(msg.sender == record.controller, "controller required");
        require(newMessageKeyHash != bytes32(0), "message key hash is zero");
        require(newMessageKeyHash != record.messageKeyHash, "message key unchanged");
        bytes32 previous = record.messageKeyHash;
        record.messageKeyHash = newMessageKeyHash;
        record.messageKeyVersion += 1;
        _bump(record);
        emit AgentMessageKeyRotated(didHash, previous, newMessageKeyHash, record.registryVersion);
    }

    function setCapabilityMetadataHash(
        string calldata DID,
        bytes32 capabilityMetadataHash
    ) external onlyOwner {
        bytes32 didHash = keccak256(bytes(DID));
        AgentRecord storage record = recordsByDIDHash[didHash];
        require(record.status != AgentStatus.NONE, "unknown DID");
        record.capabilityMetadataHash = capabilityMetadataHash;
        _bump(record);
        emit AgentCapabilityMetadataChanged(didHash, capabilityMetadataHash, record.registryVersion);
    }

    function setAgentStatus(string calldata DID, AgentStatus newStatus) external onlyOwner {
        require(
            newStatus == AgentStatus.ACTIVE ||
                newStatus == AgentStatus.SUSPENDED ||
                newStatus == AgentStatus.REVOKED,
            "invalid status"
        );
        bytes32 didHash = keccak256(bytes(DID));
        AgentRecord storage record = recordsByDIDHash[didHash];
        require(record.status != AgentStatus.NONE, "unknown DID");
        require(record.status != AgentStatus.REVOKED, "revocation is final");
        AgentStatus previous = record.status;
        require(previous != newStatus, "status unchanged");
        record.status = newStatus;
        _bump(record);
        emit AgentStatusChanged(didHash, previous, newStatus, record.registryVersion);
    }

    function resolveDID(
        string calldata DID
    ) external view returns (
        address controller,
        bytes32 messageKeyHash,
        bool active,
        uint64 messageKeyVersion
    ) {
        AgentRecord storage record = recordsByDIDHash[keccak256(bytes(DID))];
        return (
            record.controller,
            record.messageKeyHash,
            record.status == AgentStatus.ACTIVE,
            record.messageKeyVersion
        );
    }

    function getAgentByDID(
        string calldata DID
    ) external view returns (AgentRecord memory) {
        AgentRecord memory record = recordsByDIDHash[keccak256(bytes(DID))];
        require(record.status != AgentStatus.NONE, "unknown DID");
        return record;
    }

    function getAgentByID(
        string calldata agentID
    ) external view returns (AgentRecord memory) {
        bytes32 didHash = didHashByAgentIDHash[keccak256(bytes(agentID))];
        require(didHash != bytes32(0), "unknown agentID");
        return recordsByDIDHash[didHash];
    }

    function isDIDActive(string calldata DID) external view returns (bool) {
        return recordsByDIDHash[keccak256(bytes(DID))].status == AgentStatus.ACTIVE;
    }

    /// @notice Read-only compatibility view for legacy callers keyed by agentID.
    function isAgentActive(string calldata agentID) external view returns (bool) {
        bytes32 didHash = didHashByAgentIDHash[keccak256(bytes(agentID))];
        return didHash != bytes32(0) && recordsByDIDHash[didHash].status == AgentStatus.ACTIVE;
    }

    /// @notice Read-only compatibility view matching the legacy tuple shape.
    function getAgent(
        string calldata agentID
    ) external view returns (
        string memory did,
        bytes32 publicKeyHash,
        bytes32 capabilityHash,
        bool active,
        uint256 registeredAt,
        uint256 updatedAt
    ) {
        bytes32 didHash = didHashByAgentIDHash[keccak256(bytes(agentID))];
        require(didHash != bytes32(0), "unknown agentID");
        AgentRecord storage record = recordsByDIDHash[didHash];
        return (
            record.DID,
            record.messageKeyHash,
            record.capabilityMetadataHash,
            record.status == AgentStatus.ACTIVE,
            record.registeredAtBlock,
            record.updatedAtBlock
        );
    }

    function _bump(AgentRecord storage record) private {
        record.registryVersion += 1;
        record.updatedAtBlock = uint64(block.number);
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
}
