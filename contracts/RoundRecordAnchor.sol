// SPDX-License-Identifier: MIT
pragma solidity 0.8.19;

contract RoundRecordAnchor202608V1 {
    enum Status { COMPLETED, VOID }
    struct Submission {
        bytes32 protocolInstanceID; bytes32 taskID; bytes32 roundID; bytes32 snapshotDigest;
        uint32 k; uint64 deadline; Status status; uint32 evidenceSetSize;
        bool hasVerdict; bytes32 verdictDigest; bytes32 evidenceRoot;
        bytes32 aggregationVersionDigest; bytes32 evidenceEncodingVersionDigest;
        bytes32 artifactManifestRoot; bytes32 requestID; bytes32 idempotencyKey;
    }
    struct StoredRecord { bytes32 recordHash; uint64 finalizedBlock; uint64 finalizedTime; bool exists; }
    mapping(bytes32=>StoredRecord) public records;
    mapping(bytes32=>bytes32) public requestToRound;
    event RoundRecorded(bytes32 indexed roundID, bytes32 indexed recordHash, Status status, bytes32 evidenceRoot, uint64 finalizedBlock, uint64 finalizedTime);

    function submit(Submission calldata s) external returns (bool created) {
        require(s.roundID!=bytes32(0) && s.protocolInstanceID!=bytes32(0) && s.taskID!=bytes32(0),"identity");
        require(s.k>0 && s.requestID!=bytes32(0) && s.idempotencyKey!=bytes32(0),"required");
        if(s.status==Status.VOID) require(!s.hasVerdict && s.verdictDigest==bytes32(0),"VOID verdict must be empty");
        else require(s.hasVerdict && s.verdictDigest!=bytes32(0),"COMPLETED verdict required");
        require(block.timestamp>=s.deadline,"cannot finalize before deadline");
        bytes32 h=keccak256(abi.encode(s)); StoredRecord storage existing=records[s.roundID];
        if(existing.exists){ require(existing.recordHash==h,"conflicting round submission"); return false; }
        bytes32 prior=requestToRound[s.requestID]; require(prior==bytes32(0)||prior==s.roundID,"request ID conflict");
        requestToRound[s.requestID]=s.roundID;
        records[s.roundID]=StoredRecord(h,uint64(block.number),uint64(block.timestamp),true);
        emit RoundRecorded(s.roundID,h,s.status,s.evidenceRoot,uint64(block.number),uint64(block.timestamp)); return true;
    }

    function recordHash(Submission calldata s) external pure returns(bytes32){ return keccak256(abi.encode(s)); }
}
