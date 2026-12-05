import hashlib
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from bmacp.protocol_versions import (
    LEGACY_PUBLIC_KEY_ENCODING_VERSION,
    LEGACY_SIGNATURE_ENCODING_VERSION,
    LEGACY_SIGNATURE_SCHEME_VERSION,
    PUBLIC_KEY_ENCODING_VERSION,
    SIGNATURE_ENCODING_VERSION,
    SIGNATURE_SCHEME_VERSION,
)
from bmacp.session import sha256_hex


N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def hex32(value: int) -> str:
    return "0x" + int(value).to_bytes(32, "big").hex()


def normalize_hash(message_hash: str) -> bytes:
    if not isinstance(message_hash, str):
        raise TypeError("message_hash must be str")
    value = message_hash[2:] if message_hash.startswith("0x") else message_hash
    if len(value) != 64:
        raise ValueError("message_hash must encode exactly 32 bytes")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError("message_hash must be hexadecimal") from exc


def public_key_to_dict(public_key: ec.EllipticCurvePublicKey) -> dict:
    numbers = public_key.public_numbers()
    return {
        "curve": "secp256k1",
        "x": hex32(numbers.x),
        "y": hex32(numbers.y),
        "format": "uncompressed_xy",
    }


def public_key_from_dict(data: dict) -> ec.EllipticCurvePublicKey:
    if data.get("curve") not in (None, "secp256k1"):
        raise ValueError("public key curve must be secp256k1")
    x = int(str(data["x"]).removeprefix("0x"), 16)
    y = int(str(data["y"]).removeprefix("0x"), 16)
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256K1()).public_key()


def public_key_from_sec1(value: str) -> ec.EllipticCurvePublicKey:
    raw = bytes.fromhex(str(value).removeprefix("0x"))
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), raw)


def public_key_sec1(
    public_key: ec.EllipticCurvePublicKey,
    compressed: bool = True,
) -> str:
    point_format = (
        serialization.PublicFormat.CompressedPoint
        if compressed
        else serialization.PublicFormat.UncompressedPoint
    )
    raw = public_key.public_bytes(serialization.Encoding.X962, point_format)
    return "0x" + raw.hex()


def public_key_fingerprint(public_key: dict) -> str:
    """Historical AgentRegistry fingerprint over the JSON (x,y) object."""
    payload = json.dumps(
        public_key,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return sha256_hex(payload)


def sec1_public_key_fingerprint(encoded_public_key: str) -> str:
    raw = bytes.fromhex(str(encoded_public_key).removeprefix("0x"))
    return "0x" + hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class PreparedECDSASigner:
    agent_id: str
    did: str
    private_key: ec.EllipticCurvePrivateKey
    public_key_legacy: dict
    public_key_sec1_compressed: str
    public_key_sec1_uncompressed: str
    public_key_hash_legacy: str
    public_key_hash_v2: str


class ECDSASignatureManager:
    """ECDSA-secp256k1 manager backed by cryptography/OpenSSL."""

    def __init__(self, key_dir: str | None = None):
        self.key_dir = (
            Path(key_dir)
            if key_dir is not None
            else Path("results") / "state" / "protocol_keys" / "ecdsa"
        )

    def key_path(self, agent_id: str) -> Path:
        safe = agent_id.replace("/", "_").replace("\\", "_")
        return self.key_dir / f"{safe}_ecdsa_key.json"

    def load_keypair(self, agent_id: str, did: str) -> dict:
        path = self.key_path(agent_id)
        if not path.exists():
            raise FileNotFoundError(f"ECDSA key file not found: {path}")
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("agent_id") != agent_id:
            raise RuntimeError(f"Key file agent_id mismatch: {path}")
        if data.get("did") != did:
            raise RuntimeError(f"Key file DID mismatch: {path}")
        self._private_key_from_record(data)
        return data

    def load_or_create_keypair(self, agent_id: str, did: str) -> dict:
        """Provisioning-only compatibility API; formal runners must not call it."""
        path = self.key_path(agent_id)
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("agent_id") != agent_id:
                raise RuntimeError(f"Key file agent_id mismatch: {path}")
            self._private_key_from_record(data)
            if data.get("did") != did:
                data = dict(data)
                data["did_warning"] = {
                    "stored_did": data.get("did"),
                    "current_did": did,
                    "compatibility_mode": LEGACY_SIGNATURE_SCHEME_VERSION,
                }
            return data
        self.key_dir.mkdir(parents=True, exist_ok=True)
        private_key = ec.generate_private_key(ec.SECP256K1())
        public_key = public_key_to_dict(private_key.public_key())
        data = {
            "agent_id": agent_id,
            "did": did,
            "algorithm": "ECDSA-secp256k1-SHA256",
            "signature_scheme_version": SIGNATURE_SCHEME_VERSION,
            "private_key": hex32(private_key.private_numbers().private_value),
            "public_key": public_key,
            "public_key_sec1_compressed": public_key_sec1(private_key.public_key()),
            "public_key_sec1_uncompressed": public_key_sec1(
                private_key.public_key(), compressed=False
            ),
            "public_key_hash": public_key_fingerprint(public_key),
            "public_key_hash_v2": sec1_public_key_fingerprint(
                public_key_sec1(private_key.public_key())
            ),
        }
        path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return data

    def prepare_signer(
        self,
        agent_id: str,
        did: str,
        allow_create: bool = False,
    ) -> PreparedECDSASigner:
        record = (
            self.load_or_create_keypair(agent_id, did)
            if allow_create
            else self.load_keypair(agent_id, did)
        )
        private_key = self._private_key_from_record(record)
        public_key = private_key.public_key()
        legacy = public_key_to_dict(public_key)
        compressed = public_key_sec1(public_key)
        return PreparedECDSASigner(
            agent_id=agent_id,
            did=did,
            private_key=private_key,
            public_key_legacy=legacy,
            public_key_sec1_compressed=compressed,
            public_key_sec1_uncompressed=public_key_sec1(
                public_key, compressed=False
            ),
            public_key_hash_legacy=public_key_fingerprint(legacy),
            public_key_hash_v2=sec1_public_key_fingerprint(compressed),
        )

    def sign(
        self,
        agent_id: str,
        did: str,
        message_hash: str,
        *,
        allow_create: bool = False,
    ) -> dict:
        """Sign using an explicitly provisioned identity key by default.

        ``allow_create=True`` is retained for clearly selected development or
        provisioning paths. Formal and production callers must remain load-only.
        """
        signer = self.prepare_signer(agent_id, did, allow_create=allow_create)
        return self.sign_preloaded(signer, message_hash)

    def formal_signer(self, agent_id: str, did: str) -> PreparedECDSASigner:
        """Load an existing formal signer; never provision a key."""
        return self.prepare_signer(agent_id, did, allow_create=False)

    def sign_preloaded(
        self,
        signer: PreparedECDSASigner,
        message_hash: str,
    ) -> dict:
        compact = self.sign_compact_preloaded(signer, message_hash)
        r = int.from_bytes(compact[:32], "big")
        s = int.from_bytes(compact[32:], "big")
        return {
            "algorithm": "ECDSA-secp256k1-SHA256",
            "signature_scheme_version": SIGNATURE_SCHEME_VERSION,
            "public_key_encoding_version": PUBLIC_KEY_ENCODING_VERSION,
            "signature_encoding_version": SIGNATURE_ENCODING_VERSION,
            "signer_agent_id": signer.agent_id,
            "signer_did": signer.did,
            "message_hash": message_hash,
            "signature_compact": "0x" + compact.hex(),
            "r": hex32(r),
            "s": hex32(s),
            "signature": {"r": hex32(r), "s": hex32(s)},
            "public_key": signer.public_key_legacy,
            "public_key_sec1": signer.public_key_sec1_compressed,
            "public_key_sec1_uncompressed": signer.public_key_sec1_uncompressed,
            "public_key_hash": signer.public_key_hash_legacy,
            "public_key_hash_v2": signer.public_key_hash_v2,
            "low_s": True,
        }

    def sign_compact_preloaded(
        self,
        signer: PreparedECDSASigner,
        message_hash: str,
    ) -> bytes:
        digest = normalize_hash(message_hash)
        der = signer.private_key.sign(
            digest,
            ec.ECDSA(
                utils.Prehashed(hashes.SHA256()),
                deterministic_signing=True,
            ),
        )
        r, s = utils.decode_dss_signature(der)
        if s > N // 2:
            s = N - s
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def verify_compact_preloaded(
        self,
        public_key: ec.EllipticCurvePublicKey,
        message_hash: str,
        compact_signature: bytes,
    ) -> bool:
        try:
            if len(compact_signature) != 64:
                return False
            r = int.from_bytes(compact_signature[:32], "big")
            s = int.from_bytes(compact_signature[32:], "big")
            if not (1 <= r < N and 1 <= s <= N // 2):
                return False
            public_key.verify(
                utils.encode_dss_signature(r, s),
                normalize_hash(message_hash),
                ec.ECDSA(utils.Prehashed(hashes.SHA256())),
            )
            return True
        except (InvalidSignature, TypeError, ValueError):
            return False

    def verify(self, public_key: dict | str, message_hash: str, signature: dict) -> bool:
        try:
            key = (
                public_key_from_sec1(public_key)
                if isinstance(public_key, str)
                else public_key_from_dict(public_key)
            )
            r, s = self._signature_values(signature)
            if not (1 <= r < N and 1 <= s < N):
                return False
            scheme = signature.get(
                "signature_scheme_version",
                LEGACY_SIGNATURE_SCHEME_VERSION,
            )
            if scheme == SIGNATURE_SCHEME_VERSION and s > N // 2:
                return False
            if scheme not in {
                SIGNATURE_SCHEME_VERSION,
                LEGACY_SIGNATURE_SCHEME_VERSION,
            }:
                return False
            key.verify(
                utils.encode_dss_signature(r, s),
                normalize_hash(message_hash),
                ec.ECDSA(utils.Prehashed(hashes.SHA256())),
            )
            return True
        except (InvalidSignature, KeyError, TypeError, ValueError):
            return False

    @staticmethod
    def _signature_values(signature: dict) -> tuple[int, int]:
        compact = signature.get("signature_compact")
        encoding = signature.get("signature_encoding_version")
        if compact is not None and encoding == SIGNATURE_ENCODING_VERSION:
            raw = bytes.fromhex(str(compact).removeprefix("0x"))
            if len(raw) != 64:
                raise ValueError("compact signature must be 64 bytes")
            return int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
        if encoding not in (None, LEGACY_SIGNATURE_ENCODING_VERSION):
            raise ValueError("unsupported signature encoding")
        value = signature.get("signature", signature)
        r_raw = value.get("r") or signature.get("r")
        s_raw = value.get("s") or signature.get("s")
        if r_raw is None or s_raw is None:
            raise ValueError("signature r/s missing")
        return int(str(r_raw).removeprefix("0x"), 16), int(
            str(s_raw).removeprefix("0x"), 16
        )

    @staticmethod
    def _private_key_from_record(data: dict) -> ec.EllipticCurvePrivateKey:
        raw = str(data["private_key"])
        value = int(raw.removeprefix("0x"), 16)
        if not 1 <= value < N:
            raise ValueError("private key scalar is outside secp256k1 range")
        private_key = ec.derive_private_key(value, ec.SECP256K1())
        stored_public = data.get("public_key")
        if stored_public and public_key_to_dict(private_key.public_key()) != stored_public:
            raise ValueError("stored public key does not match private key")
        return private_key
