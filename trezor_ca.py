#!/usr/bin/env python3
import logging
import sys
import hashlib
import argparse
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
from struct import Struct
from datetime import datetime, timedelta, UTC
from typing import TypeVar, Callable, cast, Optional
from functools import cache
from base64 import b64encode

from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateNumbers
import trezorlib.messages
from trezorlib.client import TrezorClient, get_default_client
from trezorlib.misc import sign_identity
from trezorlib.ui import ClickUI
from trezorlib.btc import get_public_node
from trezorlib.tools import HARDENED_FLAG, Address, parse_path

from cryptography import x509
from cryptography.x509.name import NameAttributeValueType
from cryptography.utils import Buffer
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature

parser = argparse.ArgumentParser(
    prog='trezor-ca',
    description='Tool for deriving a CA from a Trezor and signing CSRs'
)

parser.add_argument(
    '--log-level',
    type=str,
    default="WARN",
    help='''
        Set logging level DEBUG,INFO,WARN,ERROR
    ''',
    metavar="LEVEL"
)

subparsers = parser.add_subparsers(
    metavar='COMMAND',
    dest='command',
    description='valid subcommands'
)

derive_ca_parser = subparsers.add_parser(
    'derive-ca', 
    help='Derive a CA certificate from the hardware wallet',
    epilog='Example: %(prog)s "gpg://admin@example.com:443/ca?index=4"',
    formatter_class=argparse.RawTextHelpFormatter
)

def gpg_identity(value):
    if not value.startswith('gpg://'):
        raise argparse.ArgumentTypeError(f"Identity URI must start with 'gpg://'")
    return value

derive_ca_parser.add_argument(
    'identity',
    type=gpg_identity,
    help='''
Identity URI for key derivation, currently must use gpg:// protocol.
Example: "gpg://ca@example.com:443/root?index=0"
    ''',
)

derive_ca_parser.add_argument(
    '--validity-days',
    type=int,
    default=36500,
    help='Certificate validity period in days (default: 36500, ~100 years)',
    metavar="DAYS"
)

sign_csr_parser = subparsers.add_parser(
    'sign-csr',
    help='Sign a CSR using a Trezor derived CA',
    epilog='Example: %(prog)s ca.crt request.csr',
    formatter_class=argparse.RawTextHelpFormatter
)

sign_csr_parser.add_argument(
    'ca_cert',
    help='Path to the CA certificate file (PEM format)'
)

sign_csr_parser.add_argument(
    'csr_file',
    help='Path to the Certificate Signing Request file (PEM format)'
)

sign_csr_parser.add_argument(
    '--validity-days',
    type=int,
    default=365,
    help='Certificate validity period in days (default: 365)',
    metavar="DAYS"
)

log = logging.getLogger("trezor-ca")

def main():
    # If no arguments provided, show help
    if len(sys.argv) == 1:
        parser.print_help()
        return 1
    
    try:
        args = parser.parse_args()

        logging.basicConfig(level=logging.getLevelNamesMapping()[args.log_level])

        if args.command == 'derive-ca':
            return derive_ca(args)
        elif args.command == 'sign-csr':
            return sign_csr(args)

    except (ValueError, FileNotFoundError) as e:
        log.error("Error: %s", e, exc_info=True)
        return 1
    except KeyboardInterrupt:
        log.info("Operation cancelled by user")
        return 130
    except Exception as e:
        log.exception("Unexpected error occurred")  # This automatically includes traceback
        return 1
    
def derive_ca(args: argparse.Namespace):
    identity = IdentityType.from_canonical(args.identity)
    log.info(f"Using identity {identity.to_canonical()}")

    client = connect_trezor()
    log.debug(f"Connected to master key {get_master_public_key_str(client)}")
    
    trezor_key = TrezorSECP256R1PrivateKey(client, identity)
    cert = create_ca(trezor_key,        
        common_name=identity.to_canonical(),
        organization=f"*Trezor: {get_master_public_key_str(client)}",
        validity_days=args.validity_days
    )
    client.close()
    
    sys.stdout.buffer.write(cert.public_bytes(serialization.Encoding.PEM))
    return 0


    
def sign_csr(args: argparse.Namespace):
    ca_cert, identity_uri, master_public_key = load_ca(args.ca_cert)
    identity = IdentityType.from_canonical(identity_uri)
    log.info(f"Using identity {identity.to_canonical()}")

    client = connect_trezor()
    if master_public_key != get_master_public_key_str(client):
        raise RuntimeError(f"CA issued by a different Trezor key")
    
    trezor_key = TrezorSECP256R1PrivateKey(client, identity)
    if trezor_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ) != ca_cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ):
        raise RuntimeError("CA certificate public key does not match Trezor public key")

    cert = create_cert_from_csr(
        path=args.csr_file,
        ca=ca_cert,
        key=trezor_key,
        validity_days=args.validity_days
    )
    client.close()
    
    sys.stdout.buffer.write(cert.public_bytes(serialization.Encoding.PEM))
    return 0

def load_ca(path: str):
    log.info(f"Loading CA from {path}")
    with open(path, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())

    common_name = None
    organization = None
    for attribute in ca_cert.subject:
        if attribute.oid == x509.NameOID.COMMON_NAME:
            common_name = str(attribute.value)
        elif attribute.oid == x509.NameOID.ORGANIZATION_NAME:
            organization = str(attribute.value)

    if not organization or not organization.startswith("*Trezor: "):
        raise RuntimeError(f"CA did not have a valid Trezor subject.organization")
    
    if not common_name or not gpg_identity(common_name):
        raise RuntimeError(f"CA did not have a valid identity in its subject.common_name")

    return (ca_cert, common_name, organization.removeprefix("*Trezor: "))

class NoPassphraseClickUI(ClickUI):
    def get_passphrase(self, available_on_device: bool = True):
        return ""

def connect_trezor() -> TrezorClient:
    log.info("Attempting to get Trezor default client")
    client = get_default_client(ui=NoPassphraseClickUI(passphrase_on_host=True))
    features = client.features
    log.info(f"Connected to {features.label} {features.device_id} (v{features.major_version}.{features.minor_version}.{features.patch_version})")
    
    return client

def get_master_public_key_str(client: TrezorClient):
    return b64encode(
        get_public_node(
            client,
            n=Address([]),
            ecdsa_curve_name="secp256k1"
        ).node.public_key, 
        altchars=b'-_'
    ).decode("ascii")

UINT32_LE_4 = Struct("<IIII")
class IdentityType(trezorlib.messages.IdentityType):
    def __new__(
        cls,
        *,
        proto: Optional["str"] = None,
        user: Optional["str"] = None,
        host: Optional["str"] = None,
        port: Optional["str"] = None,
        path: Optional["str"] = None,
        index: Optional["int"] = 0,
        skip_roundtrip: bool = False,
    ):
        # TODO I have no idea what I am doing here
        # overridden __init__ does not get called
        # super().__new__ only takes one argument
        # this class is probably broken.
        instance = super().__new__(cls)
        instance.__init__(proto=proto,user=user,host=host,port=port,path=path,index=index)

        if not skip_roundtrip:
            # Validate round-trip consistency by checking every field matches
            reconstructed = cls.from_canonical(instance.to_canonical(), skip_roundtrip=True)
            
            fields_to_check = ['proto', 'user', 'host', 'port', 'path', 'index']
            for field in fields_to_check:
                original_value = getattr(instance, field)
                reconstructed_value = getattr(reconstructed, field)
                if original_value != reconstructed_value:
                    raise ValueError(
                        f"Roundtrip validation failed for field '{field}': "
                        f"original={original_value!r}, reconstructed={reconstructed_value!r}"
                    )
        return instance

    @classmethod
    def from_canonical(cls, canonical: str, skip_roundtrip: bool = False):
        """Parse canonical representation - extract index from query"""
        parsed = urlsplit(canonical)
        
        # Parse query parameters while preserving order
        params = parse_qsl(parsed.query, keep_blank_values=True)
        
        # Find last index parameter
        # last index parameter is assumed to be the canonical one
        # others are assumed to be user provided
        last_index_pos = None
        for i, (k, v) in enumerate(params):
            if k == 'index':
                last_index_pos = i

        if last_index_pos is not None:
            # Index may not be less than zero
            # Index must fit inside 4 bytes
            index = params[last_index_pos][1]
            if not index.isdigit(): raise ValueError(f"Invalid index value {index}, expected a digit string")
            index = int(index)
            if index >= 2**32: raise ValueError(f"Index {index} is too large")
            del params[last_index_pos]
        else:
            # We provide a default, even though it is not canonical to omit
            index = 0

        # Reconstruct the Trezor path
        trezor_path = parsed.path
        if len(params):
            trezor_path += '?' + urlencode(params)
        if parsed.fragment:
            trezor_path += '#' + parsed.fragment
        
        return cls(
            proto=parsed.scheme or None,
            user=parsed.username,
            host=parsed.hostname,
            port=str(parsed.port) if parsed.port else None,
            path=trezor_path or None,
            index=index,
            skip_roundtrip=skip_roundtrip # type: ignore
        )
    
    def to_canonical(self):
        scheme = self.proto or 'https'
        
        netloc = "{user}{host}{port}".format(
            user=self.user + "@" if self.user else "",
            host=self.host,
            port=":" + self.port if self.port else ""
        )
        
        if self.path:
            path_parts = urlsplit(self.path)
            path = path_parts.path
            query = path_parts.query
            fragment = path_parts.fragment
        else:
            path = query = fragment = ''
        
        # Add mandator index param
        if query:
            query += f'&index={self.index}'
        else:
            query = f'index={self.index}'
        
        return urlunsplit((scheme, netloc, path, query, fragment))


    def serialize(self)-> str:
        return "{proto}{user}{host}{port}{path}".format(
            proto=self.proto + "://" if self.proto else "",
            user=self.user + "@" if self.user else "",
            host=self.host or "",
            port=":" + self.port if self.port else "",
            path=self.path or ""
        )
    
    def get_identity_path(self, slip_id: int):
        data = (self.index or 0).to_bytes(4, "little") + self.serialize().encode()
        digest = hashlib.sha256(data).digest()
        i1, i2, i3, i4 = UINT32_LE_4.unpack_from(digest, 0)

        return Address([
            slip_id | HARDENED_FLAG,
            i1 | HARDENED_FLAG,
            i2 | HARDENED_FLAG,
            i3 | HARDENED_FLAG,
            i4 | HARDENED_FLAG
        ])

F = TypeVar('F', bound=Callable)
def typed_cache(func: F) -> F:
    return cast(F, cache(func))

class TrezorEd25519PrivateKey(ed25519.Ed25519PrivateKey):
    def __init__(self, client: TrezorClient, identity: IdentityType):
        self.client = client
        self.identity = identity

    def private_bytes(self, encoding: serialization.Encoding, format: serialization.PrivateFormat, encryption_algorithm: serialization.KeySerializationEncryption) -> bytes:
        raise NotImplementedError("unavailable")
    
    def private_bytes_raw(self) -> bytes:
        raise NotImplementedError("unavailable")
    
    def __copy__(self) -> ed25519.Ed25519PrivateKey:
        raise NotImplementedError("unavailable")
    
    @typed_cache
    def public_key(self) -> ed25519.Ed25519PublicKey:
        result = get_public_node(
            self.client,
            n=self.identity.get_identity_path(13), # trezor-firmware hard-codes 13
            ecdsa_curve_name='ed25519'
        )
        public_key_bytes = result.node.public_key
        return ed25519.Ed25519PublicKey.from_public_bytes(public_key_bytes[1:])
    
    def sign(self, data: bytes) -> bytes:
        log.info("Requesting Ed25519 signature from Trezor")
        result = sign_identity(
            self.client,
            identity=self.identity,
            challenge_hidden=data,
            challenge_visual='',
            ecdsa_curve_name='ed25519'
        )
        
        # Trezor returns 65-byte signature with 0x00 prefix for Ed25519
        signature = bytes(result.signature)
        if len(signature) == 65 and signature[0] == 0x00:
            signature = signature[1:]
        
        if len(signature) != 64:
            raise ValueError(f"Invalid Ed25519 signature length: {len(signature)}")
        
        return signature
    
class TrezorSECP256R1PrivateKey(ec.EllipticCurvePrivateKey):
    def __init__(self, client: TrezorClient, identity: IdentityType):
        self.client = client
        self.identity = identity

    def private_numbers(self) -> EllipticCurvePrivateNumbers:
        raise NotImplementedError("unavailable")

    def private_bytes(self, encoding: serialization.Encoding, format: serialization.PrivateFormat, encryption_algorithm: serialization.KeySerializationEncryption) -> bytes:
        raise NotImplementedError("unavailable")
    
    def private_bytes_raw(self) -> bytes:
        raise NotImplementedError("unavailable")
    
    def __copy__(self) -> ec.EllipticCurvePrivateKey:
        raise NotImplementedError("unavailable")
    
    @property
    def curve(self) -> ec.EllipticCurve:
        return ec.SECP256R1()
    
    @property
    def key_size(self) -> int:
        return 256
    
    @typed_cache
    def public_key(self) -> ec.EllipticCurvePublicKey:
        result = get_public_node(
            self.client,
            n=self.identity.get_identity_path(13), # trezor-firmware hard-codes 13
            ecdsa_curve_name='nist256p1'
        )
        public_key_bytes = bytes(result.node.public_key)
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key_bytes)
    
    def sign(self, data: Buffer, signature_algorithm: ec.EllipticCurveSignatureAlgorithm) -> bytes:
        if signature_algorithm and not isinstance(signature_algorithm.algorithm, Prehashed):
            digest = hashes.Hash(signature_algorithm.algorithm)
            digest.update(data)
            data = digest.finalize()
        
        # Validate input length for ECDSA
        if len(data) != 32:
            raise ValueError(f"ECDSA signing requires exactly 32 bytes of data, got {len(data)} bytes")

        log.info("Requesting ECDSA signature from Trezor...")
        result = sign_identity(
            self.client,
            identity=self.identity,
            challenge_hidden=data,
            challenge_visual='Signing CA certificate',
            ecdsa_curve_name='nist256p1'
        )

        signature = result.signature

        # Trezor returns 65-byte signature with 0x00 prefix for NIST256p1
        signature = bytes(result.signature)
        if len(signature) == 65 and signature[0] == 0x00:
            signature = signature[1:]
        
        if len(signature) != 64:
            raise ValueError(f"Invalid NIST256p1 signature length: {len(signature)}")
        
        # Convert to DER format using cryptography's utilities
        der_signature = encode_dss_signature(
            int.from_bytes(signature[:32], 'big'), 
            int.from_bytes(signature[32:], 'big')
        )
        
        return der_signature

    
    def exchange(self, algorithm: ec.ECDH, peer_public_key: ec.EllipticCurvePublicKey) -> bytes:
        raise NotImplementedError("unavailable")

def create_ca(
        private_key: TrezorEd25519PrivateKey | TrezorSECP256R1PrivateKey, 
        organization: str,
        common_name: str,
        validity_days: int 
) -> x509.Certificate:
    log.info("Building CA certificate...")
    subject = issuer = x509.Name([
        x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(x509.NameOID.COMMON_NAME, common_name),
    ])
    
    builder = x509.CertificateBuilder()
    builder = builder.subject_name(subject)
    builder = builder.issuer_name(issuer)
    builder = builder.public_key(private_key.public_key())
    builder = builder.serial_number(x509.random_serial_number())
    
    # Set validity period
    not_before = datetime.now(UTC)
    not_after = not_before + timedelta(days=validity_days)
    builder = builder.not_valid_before(not_before)
    builder = builder.not_valid_after(not_after)
    
    # Add CA extensions
    builder = builder.add_extension(
        x509.BasicConstraints(ca=True, path_length=None),
        critical=True,
    )
    
    builder = builder.add_extension(
        x509.KeyUsage(
            digital_signature=True,
            key_cert_sign=True,
            crl_sign=True,
            key_encipherment=False,
            content_commitment=False,
            data_encipherment=False,
            key_agreement=False,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    )
    
    builder = builder.add_extension(
        x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
        critical=False,
    )
    
    builder = builder.add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(private_key.public_key()),
        critical=False,
    )
    
    if isinstance(private_key, TrezorEd25519PrivateKey):
        certificate = builder.sign(private_key, algorithm=None)
    elif isinstance(private_key, TrezorSECP256R1PrivateKey):
        certificate = builder.sign(private_key, hashes.SHA256())
    else:
        raise ValueError(f"Unknown key type: {type(private_key)}")
    
    return certificate

def create_cert_from_csr(
        path: str,
        ca: x509.Certificate,
        key: TrezorSECP256R1PrivateKey | TrezorEd25519PrivateKey,
        validity_days: int
):
    log.info(f"Loading CSR from {path}")
    with open(path, "rb") as f:
            csr = x509.load_pem_x509_csr(f.read())
    
    # Create certificate from CSR
    log.info("Creating certificate from CSR...")
    builder = x509.CertificateBuilder()
    builder = builder.subject_name(csr.subject)
    builder = builder.issuer_name(ca.subject)
    builder = builder.public_key(csr.public_key())
    builder = builder.serial_number(x509.random_serial_number())
    
    not_before = datetime.now(UTC)
    not_after = not_before + timedelta(days=validity_days)
    builder = builder.not_valid_before(not_before)
    builder = builder.not_valid_after(not_after)
    
    builder = builder.add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), # type: ignore
        critical=False,
    )

    # Copy extensions from CSR
    for extension in csr.extensions:
        builder = builder.add_extension(extension.value, extension.critical)

    if isinstance(key, TrezorEd25519PrivateKey):
        certificate = builder.sign(key, algorithm=None)
    elif isinstance(key, TrezorSECP256R1PrivateKey):
        certificate = builder.sign(key, hashes.SHA256())
    else:
        raise ValueError(f"Unknown key type: {type(key)}")
    
    return certificate

if __name__ == "__main__":
    sys.exit(main())
