"""Version identifiers for persisted ANCHOR/BMACP protocol records."""

LEGACY_SIGNATURE_SCHEME_VERSION = "bmacp-pure-python-ecdsa-v1"
SIGNATURE_SCHEME_VERSION = "cryptography-openssl-ecdsa-secp256k1-v1"

LEGACY_PUBLIC_KEY_ENCODING_VERSION = "json-xy-uncompressed-v1"
PUBLIC_KEY_ENCODING_VERSION = "sec1-compressed-v1"

LEGACY_SIGNATURE_ENCODING_VERSION = "hex-rs-dict-v1"
SIGNATURE_ENCODING_VERSION = "compact-rs-64-v1"

LEGACY_CANONICALIZATION_VERSION = "legacy-python-canonical-v1"
CANONICALIZATION_VERSION = "anchor-strict-json-v1"
JCS_CANONICALIZATION_VERSION = "JCS-v1"

LEGACY_MESSAGE_ENVELOPE_VERSION = "bmacp-message-envelope-v1"
MESSAGE_ENVELOPE_VERSION = "anchor-message-envelope-v2"

MERKLE_POLICY_VERSION = "anchor-ordered-sha256-duplicate-odd-v1"
ZKP_ARTIFACT_VERSION = "groth16-level3-public-ptau-private-phase2-v1"


def current_protocol_versions() -> dict[str, str]:
    return {
        "signature_scheme_version": SIGNATURE_SCHEME_VERSION,
        "public_key_encoding_version": PUBLIC_KEY_ENCODING_VERSION,
        "signature_encoding_version": SIGNATURE_ENCODING_VERSION,
        "canonicalization_version": CANONICALIZATION_VERSION,
        "message_envelope_version": MESSAGE_ENVELOPE_VERSION,
        "merkle_policy_version": MERKLE_POLICY_VERSION,
        "zkp_artifact_version": ZKP_ARTIFACT_VERSION,
    }
