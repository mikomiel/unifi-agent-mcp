"""Ephemeral cryptographic fixtures and canonical helpers for contract tests.

All TLS certificates and Ed25519 signing keys are generated at runtime into a
temporary directory via ``openssl`` so no private key material is ever stored in
the repository. Uses only the Python standard library.
"""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Strictly synthetic RFC 5737 / documentation identifiers.
SITE_ID = "a1000000-0000-4000-8000-000000000001"
OTHER_SITE_ID = "a1000000-0000-4000-8000-000000000004"
SOURCE_ZONE_ID = "a1000000-0000-4000-8000-000000000002"
DEST_ZONE_ID = "a1000000-0000-4000-8000-000000000003"
OTHER_ZONE_ID = "a1000000-0000-4000-8000-000000000005"

NETWORK_ID = "a4000000-0000-4000-8000-000000000001"
OTHER_NETWORK_ID = "a4000000-0000-4000-8000-000000000002"
DEVICE_ID = "a4000000-0000-4000-8000-000000000010"
CLIENT_ID = "a4000000-0000-4000-8000-000000000020"
OTHER_CLIENT_ID = "a4000000-0000-4000-8000-000000000021"

POLICY_1_ID = "a2000000-0000-4000-8000-000000000001"
POLICY_2_ID = "a2000000-0000-4000-8000-000000000002"
POLICY_3_ID = "a2000000-0000-4000-8000-000000000003"
POLICY_SYSTEM_ID = "a2000000-0000-4000-8000-000000000090"
NEW_POLICY_ID = "a2000000-0000-4000-8000-0000000000ff"

LIST_ID = "a3000000-0000-4000-8000-000000000001"
OTHER_LIST_ID = "a3000000-0000-4000-8000-000000000002"
NEW_LIST_ID = "a3000000-0000-4000-8000-0000000000ff"

REQUEST_1_ID = "a5000000-0000-4000-8000-000000000001"
REQUEST_2_ID = "a5000000-0000-4000-8000-000000000002"

EXECUTOR_IDENTITY = "contract-executor"
READ_TOKEN = "contract-read-value-" + "r" * 32
REQUEST_TOKEN = "contract-request-value-" + "q" * 32
CONTROLLER_INSPECT_VALUE = "contract-unifi-inspect-fixture"
WRITE_KEY = "contract-unifi-write-key"

DEFAULT_SCOPE: dict[str, Any] = {
    "targets": [
        {
            "site_id": SITE_ID,
            "source_zone": SOURCE_ZONE_ID,
            "destination_zone": DEST_ZONE_ID,
        }
    ],
    "protected_policy_ids": [POLICY_3_ID],
    "allow_reorder": True,
    "traffic_list_sites": [SITE_ID],
}

TEMPLATE_VARS: dict[str, str] = {
    "SITE_ID": SITE_ID,
    "OTHER_SITE_ID": OTHER_SITE_ID,
    "SOURCE_ZONE_ID": SOURCE_ZONE_ID,
    "DEST_ZONE_ID": DEST_ZONE_ID,
    "OTHER_ZONE_ID": OTHER_ZONE_ID,
    "NETWORK_ID": NETWORK_ID,
    "OTHER_NETWORK_ID": OTHER_NETWORK_ID,
    "DEVICE_ID": DEVICE_ID,
    "CLIENT_ID": CLIENT_ID,
    "OTHER_CLIENT_ID": OTHER_CLIENT_ID,
    "POLICY_1_ID": POLICY_1_ID,
    "POLICY_2_ID": POLICY_2_ID,
    "POLICY_3_ID": POLICY_3_ID,
    "POLICY_SYSTEM_ID": POLICY_SYSTEM_ID,
    "NEW_POLICY_ID": NEW_POLICY_ID,
    "LIST_ID": LIST_ID,
    "OTHER_LIST_ID": OTHER_LIST_ID,
    "NEW_LIST_ID": NEW_LIST_ID,
    "REQUEST_1_ID": REQUEST_1_ID,
    "REQUEST_2_ID": REQUEST_2_ID,
    "EXECUTOR_IDENTITY": EXECUTOR_IDENTITY,
}


def canonical_json(value: Any) -> bytes:
    """Return the broker's canonical JSON encoding used for digests and signatures."""
    return json.dumps(
        value,
        separators=(",", ":"),
        sort_keys=True,
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def _run_openssl(args: list[str], *, cwd: Path | None = None) -> bytes:
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("openssl is required to generate ephemeral contract fixtures")
    proc = subprocess.run(
        [openssl, *args],
        cwd=cwd,
        check=False,
        capture_output=True,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"openssl {' '.join(args[:3])} failed: {detail}")
    return proc.stdout


def _openssh_ed25519_public(priv_pem: Path, comment: str) -> bytes:
    der = _run_openssl(["pkey", "-in", str(priv_pem), "-pubout", "-outform", "DER"])
    if len(der) < 32:
        raise RuntimeError("unexpected Ed25519 DER public key length")
    raw_pub = der[-32:]
    key_type = b"ssh-ed25519"
    blob = (
        struct.pack(">I", len(key_type))
        + key_type
        + struct.pack(">I", len(raw_pub))
        + raw_pub
    )
    encoded = base64.b64encode(blob).decode("ascii")
    return f"ssh-ed25519 {encoded} {comment}\n".encode("ascii")


def _generate_self_signed_cert(root: Path, name: str) -> tuple[Path, Path]:
    """Generate a self-signed server certificate suitable for exact leaf pinning."""
    key_path = root / f"{name}.key"
    cert_path = root / f"{name}.crt"
    _run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "2",
            "-subj",
            f"/CN={name}.example.test",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
            "-addext",
            "extendedKeyUsage=serverAuth",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ]
    )
    return cert_path, key_path


def _generate_cert(
    root: Path,
    name: str,
    ca_cert: Path,
    ca_key: Path,
    *,
    is_client: bool = False,
) -> tuple[Path, Path]:
    key_path = root / f"{name}.key"
    csr_path = root / f"{name}.csr"
    cert_path = root / f"{name}.crt"
    ext_path = root / f"{name}.ext"
    _run_openssl(
        [
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(csr_path),
            "-subj",
            f"/CN={name}.example.test",
        ]
    )
    if is_client:
        ext_path.write_text(
            "basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n",
            encoding="utf-8",
        )
    else:
        ext_path.write_text(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
            encoding="utf-8",
        )
    _run_openssl(
        [
            "x509",
            "-req",
            "-in",
            str(csr_path),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(cert_path),
            "-days",
            "2",
            "-extfile",
            str(ext_path),
        ]
    )
    return cert_path, key_path


@dataclass(frozen=True)
class EphemeralPKI:
    """Temporary CA, server/client TLS certs, Ed25519 keys, and config files."""

    root: Path
    ca_cert: Path
    controller_cert: Path
    controller_key: Path
    wrong_pin_cert: Path
    broker_cert: Path
    broker_key: Path
    client_cert: Path
    client_key: Path
    signing_priv_pem: Path
    signing_pub_ssh: Path
    alt_signing_priv_pem: Path
    scope_file: Path
    empty_file: Path
    inspect_value_file: Path
    write_key_file: Path
    read_token_file: Path
    request_token_file: Path

    def sign(self, payload: bytes, *, wrong_key: bool = False) -> str:
        """Sign ``payload`` with Ed25519 and return unpadded base64url text."""
        key = self.alt_signing_priv_pem if wrong_key else self.signing_priv_pem
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            msg_path = Path(tmp) / "msg.bin"
            sig_path = Path(tmp) / "sig.bin"
            msg_path.write_bytes(payload)
            _run_openssl(
                [
                    "pkeyutl",
                    "-sign",
                    "-inkey",
                    str(key),
                    "-rawin",
                    "-in",
                    str(msg_path),
                    "-out",
                    str(sig_path),
                ]
            )
            return (
                base64.urlsafe_b64encode(sig_path.read_bytes())
                .rstrip(b"=")
                .decode("ascii")
            )

    def build_claim(
        self,
        *,
        request_id: str,
        proposal: dict[str, Any],
        executor_identity: str = EXECUTOR_IDENTITY,
        issued_at: int,
        expires_at: int,
        schema: str = "unifi-firewall-approval.v1",
        digest_override: str | None = None,
        wrong_key: bool = False,
        corrupt_signature: bool = False,
    ) -> dict[str, Any]:
        """Build a signed broker claim payload for executor contract tests."""
        digest = (
            digest_override
            if digest_override is not None
            else sha256_hex(canonical_json(proposal))
        )
        grant = {
            "schema": schema,
            "request_id": request_id,
            "proposal_digest": digest,
            "executor": executor_identity,
            "issued_at": issued_at,
            "expires_at": expires_at,
        }
        signature = self.sign(canonical_json(grant), wrong_key=wrong_key)
        if corrupt_signature:
            padded = signature + "=" * (-len(signature) % 4)
            raw = bytearray(base64.urlsafe_b64decode(padded))
            raw[0] ^= 0xFF
            signature = (
                base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")
            )
        return {"grant": grant, "proposal": proposal, "signature": signature}


def create_ephemeral_pki(base_dir: Path) -> EphemeralPKI:
    """Generate all ephemeral certs, keys, scope, and token files in ``base_dir``."""
    base_dir.mkdir(parents=True, exist_ok=True)
    ca_key = base_dir / "ca.key"
    ca_cert = base_dir / "ca.crt"
    _run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_cert),
            "-days",
            "2",
            "-subj",
            "/CN=contract-ca.example.test",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ]
    )
    controller_cert, controller_key = _generate_self_signed_cert(base_dir, "controller")
    wrong_pin_cert, _ = _generate_self_signed_cert(base_dir, "wrong-pin")
    broker_cert, broker_key = _generate_cert(base_dir, "broker", ca_cert, ca_key)
    client_cert, client_key = _generate_cert(
        base_dir, "mcp-client", ca_cert, ca_key, is_client=True
    )

    signing_priv_pem = base_dir / "broker-signing.pem"
    alt_signing_priv_pem = base_dir / "alt-signing.pem"
    _run_openssl(["genpkey", "-algorithm", "ED25519", "-out", str(signing_priv_pem)])
    _run_openssl(
        ["genpkey", "-algorithm", "ED25519", "-out", str(alt_signing_priv_pem)]
    )
    signing_pub_ssh = base_dir / "broker-signing.pub"
    signing_pub_ssh.write_bytes(
        _openssh_ed25519_public(signing_priv_pem, "contract-signing-key")
    )

    scope_file = base_dir / "scope.json"
    scope_file.write_text(json.dumps(DEFAULT_SCOPE, indent=2), encoding="utf-8")

    empty_file = base_dir / "empty.pem"
    empty_file.write_text("\n", encoding="utf-8")

    inspect_value_file = base_dir / "inspect.txt"
    inspect_value_file.write_text(CONTROLLER_INSPECT_VALUE + "\n", encoding="utf-8")

    write_key_file = base_dir / "write.key"
    write_key_file.write_text(WRITE_KEY + "\n", encoding="utf-8")

    read_token_file = base_dir / "read.tok"
    read_token_file.write_text(READ_TOKEN + "\n", encoding="utf-8")

    request_token_file = base_dir / "request.tok"
    request_token_file.write_text(REQUEST_TOKEN + "\n", encoding="utf-8")

    return EphemeralPKI(
        root=base_dir,
        ca_cert=ca_cert,
        controller_cert=controller_cert,
        controller_key=controller_key,
        wrong_pin_cert=wrong_pin_cert,
        broker_cert=broker_cert,
        broker_key=broker_key,
        client_cert=client_cert,
        client_key=client_key,
        signing_priv_pem=signing_priv_pem,
        signing_pub_ssh=signing_pub_ssh,
        alt_signing_priv_pem=alt_signing_priv_pem,
        scope_file=scope_file,
        empty_file=empty_file,
        inspect_value_file=inspect_value_file,
        write_key_file=write_key_file,
        read_token_file=read_token_file,
        request_token_file=request_token_file,
    )
