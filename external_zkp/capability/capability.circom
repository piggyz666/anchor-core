pragma circom 2.1.6;

include "../../node_modules/circomlib/circuits/comparators.circom";
include "../../node_modules/circomlib/circuits/bitify.circom";
include "../../node_modules/circomlib/circuits/sha256/sha256.circom";

template BooleanVector(n) {
    signal input in[n];
    for (var i = 0; i < n; i++) {
        in[i] * (in[i] - 1) === 0;
    }
}

template DigestLimbs() {
    signal input bits[256];
    signal output limb[4];
    component values[4];
    for (var i = 0; i < 4; i++) {
        values[i] = Bits2Num(64);
        for (var j = 0; j < 64; j++) {
            values[i].in[j] <== bits[i * 64 + 63 - j];
        }
        limb[i] <== values[i].out;
    }
}

template BindDigest() {
    signal input bits[256];
    signal input publicLimb[4];
    component bools = BooleanVector(256);
    component limbs = DigestLimbs();
    for (var i = 0; i < 256; i++) {
        bools.in[i] <== bits[i];
        limbs.bits[i] <== bits[i];
    }
    for (var j = 0; j < 4; j++) {
        limbs.limb[j] === publicLimb[j];
    }
}

template Capability202608V1(MAX_BENCHMARK_RECORDS) {
    // Frozen relation constants. Changing any value changes the R1CS.
    var BENCHMARK_ROOT_TAG = 5562299936716894257;       // ASCII "M1BRv001"
    var PREDICTION_COMMITMENT_TAG = 5562315329879683121; // ASCII "M1PRv001"
    var SCORE_COMMITMENT_TAG = 5562318563990057009;     // ASCII "M1SCv001"
    var TRANSCRIPT_TAG = 5562319727926194225;           // ASCII "M1TRv001"
    // 33 public field elements: eight SHA-256 digests represented as four
    // uint64 limbs, followed by the public threshold.
    signal input statementDigest[4];
    signal input modelCommitment[4];
    signal input benchmarkRoot[4];
    signal input evaluatorVersion[4];
    signal input policyID[4];
    signal input scoreEncodingHash[4];
    signal input scoreCommitment[4];
    signal input evaluationTranscriptDigest[4];
    signal input threshold;

    // Private digest bit-decompositions bound to the public limbs.
    signal input statementDigest_bits[256];
    signal input modelCommitment_bits[256];
    signal input benchmarkRoot_bits[256];
    signal input evaluatorVersion_bits[256];
    signal input policyID_bits[256];
    signal input scoreEncodingHash_bits[256];
    signal input scoreCommitment_bits[256];
    signal input evaluationTranscriptDigest_bits[256];

    // Restricted capability-attestation witness.  Canonical benchmark slots
    // are defined by the governance-approved manifest digest.  Unused slots
    // are inactive and must have zero labels.
    signal input benchmark_manifest_digest_bits[256];
    signal input active_record_bits[MAX_BENCHMARK_RECORDS];
    signal input ground_truth_bits[MAX_BENCHMARK_RECORDS];
    signal input prediction_bits[MAX_BENCHMARK_RECORDS];
    signal input score_blinding_bits[128];
    signal input score_micro;

    component bound[8];
    for (var d = 0; d < 8; d++) {
        bound[d] = BindDigest();
    }
    for (var b = 0; b < 256; b++) {
        bound[0].bits[b] <== statementDigest_bits[b];
        bound[1].bits[b] <== modelCommitment_bits[b];
        bound[2].bits[b] <== benchmarkRoot_bits[b];
        bound[3].bits[b] <== evaluatorVersion_bits[b];
        bound[4].bits[b] <== policyID_bits[b];
        bound[5].bits[b] <== scoreEncodingHash_bits[b];
        bound[6].bits[b] <== scoreCommitment_bits[b];
        bound[7].bits[b] <== evaluationTranscriptDigest_bits[b];
    }
    for (var l = 0; l < 4; l++) {
        bound[0].publicLimb[l] <== statementDigest[l];
        bound[1].publicLimb[l] <== modelCommitment[l];
        bound[2].publicLimb[l] <== benchmarkRoot[l];
        bound[3].publicLimb[l] <== evaluatorVersion[l];
        bound[4].publicLimb[l] <== policyID[l];
        bound[5].publicLimb[l] <== scoreEncodingHash[l];
        bound[6].publicLimb[l] <== scoreCommitment[l];
        bound[7].publicLimb[l] <== evaluationTranscriptDigest[l];
    }

    component manifestBools = BooleanVector(256);
    component activeBools = BooleanVector(MAX_BENCHMARK_RECORDS);
    component truthBools = BooleanVector(MAX_BENCHMARK_RECORDS);
    component predictionBools = BooleanVector(MAX_BENCHMARK_RECORDS);
    component blindBools = BooleanVector(128);

    for (var i = 0; i < 256; i++) {
        manifestBools.in[i] <== benchmark_manifest_digest_bits[i];
    }
    for (var j = 0; j < MAX_BENCHMARK_RECORDS; j++) {
        activeBools.in[j] <== active_record_bits[j];
        truthBools.in[j] <== ground_truth_bits[j];
        predictionBools.in[j] <== prediction_bits[j];

        // Inactive slots are canonical zero padding.
        ground_truth_bits[j] * (1 - active_record_bits[j]) === 0;
        prediction_bits[j] * (1 - active_record_bits[j]) === 0;
    }
    for (var k = 0; k < 128; k++) {
        blindBools.in[k] <== score_blinding_bits[k];
    }

    // Derive record count and the confusion matrix from the committed private
    // record vector.  TP/FP/FN are not free witness inputs.
    signal recordCountAcc[MAX_BENCHMARK_RECORDS + 1];
    signal tpAcc[MAX_BENCHMARK_RECORDS + 1];
    signal fpAcc[MAX_BENCHMARK_RECORDS + 1];
    signal fnAcc[MAX_BENCHMARK_RECORDS + 1];
    signal tpTerm[MAX_BENCHMARK_RECORDS];
    signal fpTerm[MAX_BENCHMARK_RECORDS];
    signal fnTerm[MAX_BENCHMARK_RECORDS];

    recordCountAcc[0] <== 0;
    tpAcc[0] <== 0;
    fpAcc[0] <== 0;
    fnAcc[0] <== 0;
    for (var r = 0; r < MAX_BENCHMARK_RECORDS; r++) {
        tpTerm[r] <== ground_truth_bits[r] * prediction_bits[r];
        fpTerm[r] <== (active_record_bits[r] - ground_truth_bits[r]) * prediction_bits[r];
        fnTerm[r] <== ground_truth_bits[r] * (active_record_bits[r] - prediction_bits[r]);
        recordCountAcc[r + 1] <== recordCountAcc[r] + active_record_bits[r];
        tpAcc[r + 1] <== tpAcc[r] + tpTerm[r];
        fpAcc[r + 1] <== fpAcc[r] + fpTerm[r];
        fnAcc[r + 1] <== fnAcc[r] + fnTerm[r];
    }

    signal recordCount;
    signal tp;
    signal fp;
    signal fn;
    recordCount <== recordCountAcc[MAX_BENCHMARK_RECORDS];
    tp <== tpAcc[MAX_BENCHMARK_RECORDS];
    fp <== fpAcc[MAX_BENCHMARK_RECORDS];
    fn <== fnAcc[MAX_BENCHMARK_RECORDS];

    component recordCountBits = Num2Bits(32);
    component tpBits = Num2Bits(32);
    component fpBits = Num2Bits(32);
    component fnBits = Num2Bits(32);
    recordCountBits.in <== recordCount;
    tpBits.in <== tp;
    fpBits.in <== fp;
    fnBits.in <== fn;
    component recordCountZero = IsZero();
    recordCountZero.in <== recordCount;
    recordCountZero.out === 0;

    // benchmarkRoot = SHA256("M1BRv001" || manifestDigest || recordCount_u32_be
    //                        || activeBitmap || groundTruthBitmap)
    component benchmarkHash = Sha256(352 + 2 * MAX_BENCHMARK_RECORDS);
    for (var brt = 0; brt < 64; brt++) {
        benchmarkHash.in[brt] <== (BENCHMARK_ROOT_TAG >> (63 - brt)) & 1;
    }
    for (var bmd = 0; bmd < 256; bmd++) {
        benchmarkHash.in[64 + bmd] <== benchmark_manifest_digest_bits[bmd];
    }
    for (var rcb = 0; rcb < 32; rcb++) {
        benchmarkHash.in[320 + rcb] <== recordCountBits.out[31 - rcb];
    }
    for (var ab = 0; ab < MAX_BENCHMARK_RECORDS; ab++) {
        benchmarkHash.in[352 + ab] <== active_record_bits[ab];
        benchmarkHash.in[352 + MAX_BENCHMARK_RECORDS + ab] <== ground_truth_bits[ab];
    }
    for (var bro = 0; bro < 256; bro++) {
        benchmarkHash.out[bro] === benchmarkRoot_bits[bro];
    }

    // predictionArtifactHash = SHA256("M1PRv001" || benchmarkRoot
    //                                 || activeBitmap || predictionBitmap)
    component predictionHash = Sha256(320 + 2 * MAX_BENCHMARK_RECORDS);
    for (var prt = 0; prt < 64; prt++) {
        predictionHash.in[prt] <== (PREDICTION_COMMITMENT_TAG >> (63 - prt)) & 1;
    }
    for (var prb = 0; prb < 256; prb++) {
        predictionHash.in[64 + prb] <== benchmarkRoot_bits[prb];
        predictionHash.in[320 + prb] <== active_record_bits[prb];
        predictionHash.in[320 + MAX_BENCHMARK_RECORDS + prb] <== prediction_bits[prb];
    }

    // Fixed-point micro-F1: floor(2_000_000 * TP / (2*TP + FP + FN)).
    component scoreRange = Num2Bits(20);
    component thresholdRange = Num2Bits(20);
    scoreRange.in <== score_micro;
    thresholdRange.in <== threshold;
    component scoreMax = LessThan(20);
    component thresholdMax = LessThan(20);
    scoreMax.in[0] <== score_micro;
    scoreMax.in[1] <== 1000001;
    thresholdMax.in[0] <== threshold;
    thresholdMax.in[1] <== 1000001;
    scoreMax.out === 1;
    thresholdMax.out === 1;

    signal denominator;
    signal numerator;
    signal remainder;
    denominator <== 2 * tp + fp + fn;
    numerator <== 2000000 * tp;
    remainder <== numerator - score_micro * denominator;
    component denominatorRange = Num2Bits(32);
    component numeratorRange = Num2Bits(48);
    component remainderRange = Num2Bits(32);
    denominatorRange.in <== denominator;
    numeratorRange.in <== numerator;
    remainderRange.in <== remainder;
    component denominatorZero = IsZero();
    denominatorZero.in <== denominator;
    score_micro * denominatorZero.out === 0;
    component remainderBelow = LessThan(32);
    remainderBelow.in[0] <== remainder;
    remainderBelow.in[1] <== denominator;
    remainderBelow.out === 1 - denominatorZero.out;
    component belowThreshold = LessThan(20);
    belowThreshold.in[0] <== score_micro;
    belowThreshold.in[1] <== threshold;
    belowThreshold.out === 0;

    // scoreCommitment = SHA256("M1SCv001" || score_u32_be || blinding_128)
    component scoreHash = Sha256(224);
    for (var sct = 0; sct < 64; sct++) {
        scoreHash.in[sct] <== (SCORE_COMMITMENT_TAG >> (63 - sct)) & 1;
    }
    for (var scb = 0; scb < 32; scb++) {
        if (scb < 12) {
            scoreHash.in[64 + scb] <== 0;
        } else {
            scoreHash.in[64 + scb] <== scoreRange.out[31 - scb];
        }
    }
    for (var srb = 0; srb < 128; srb++) {
        scoreHash.in[96 + srb] <== score_blinding_bits[srb];
    }
    for (var sco = 0; sco < 256; sco++) {
        scoreHash.out[sco] === scoreCommitment_bits[sco];
    }

    // evaluationTranscriptDigest = SHA256("M1TRv001" || seven bound digests
    //     || predictionArtifactHash || TP_u32 || FP_u32 || FN_u32 || score_u32)
    component transcriptHash = Sha256(1984);
    for (var trt = 0; trt < 64; trt++) {
        transcriptHash.in[trt] <== (TRANSCRIPT_TAG >> (63 - trt)) & 1;
    }
    for (var tb = 0; tb < 256; tb++) {
        transcriptHash.in[64 + tb] <== statementDigest_bits[tb];
        transcriptHash.in[320 + tb] <== modelCommitment_bits[tb];
        transcriptHash.in[576 + tb] <== benchmarkRoot_bits[tb];
        transcriptHash.in[832 + tb] <== evaluatorVersion_bits[tb];
        transcriptHash.in[1088 + tb] <== policyID_bits[tb];
        transcriptHash.in[1344 + tb] <== scoreEncodingHash_bits[tb];
        transcriptHash.in[1600 + tb] <== predictionHash.out[tb];
    }
    for (var cb = 0; cb < 32; cb++) {
        transcriptHash.in[1856 + cb] <== tpBits.out[31 - cb];
        transcriptHash.in[1888 + cb] <== fpBits.out[31 - cb];
        transcriptHash.in[1920 + cb] <== fnBits.out[31 - cb];
        if (cb < 12) {
            transcriptHash.in[1952 + cb] <== 0;
        } else {
            transcriptHash.in[1952 + cb] <== scoreRange.out[31 - cb];
        }
    }
    for (var tho = 0; tho < 256; tho++) {
        transcriptHash.out[tho] === evaluationTranscriptDigest_bits[tho];
    }
}

component main {
    public [
        statementDigest,
        modelCommitment,
        benchmarkRoot,
        evaluatorVersion,
        policyID,
        scoreEncodingHash,
        scoreCommitment,
        evaluationTranscriptDigest,
        threshold
    ]
} = Capability202608V1(256);
