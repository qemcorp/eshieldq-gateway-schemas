#!/usr/bin/python3


from enum import Enum
from typing import Any, List

from pydantic import BaseModel, Field, GetCoreSchemaHandler
from pydantic_core import PydanticCustomError, core_schema

API_CERTS = "/certs"
API_CERTS_V1 = API_CERTS + "/v1"
API_CERTS_V2 = API_CERTS + "/v2"


class HexString(str):
    """Represents a Hex String and provides methods for validation."""

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source: type[Any], handler: GetCoreSchemaHandler
    ) -> core_schema.CoreSchema:

        return core_schema.with_info_before_validator_function(
            cls._validate,
            core_schema.str_schema(),
        )

    @classmethod
    def _validate(cls, __input_value: str, _: Any) -> str:
        """
        Validate a Hex String from the provided str value.

        """
        return cls.validate_hex_string(__input_value)

    @staticmethod
    def validate_hex_string(value: str) -> str:
        """
        Validate a Hex String from the provided byte value.
        """
        # Neither message nor context names the value: a hex string can be a
        # PPK, and a validation error must not repeat a secret.
        if len(value) % 2 != 0:
            raise PydanticCustomError(
                "hex_string_len",
                "A hex string must have an even number of digits",
            )
        if not all(c in "0123456789abcdefABCDEF" for c in value):
            raise PydanticCustomError(
                "hex_string",
                "A hex string may contain only 0-9 and a-f (either case)",
            )
        return value


class CertUsageEnum(str, Enum):
    IPSEC = "ipsec"
    HTTPS_CLIENT = "https_client"
    HTTPS_SERVER = "https_server"
    SYSLOG_CLIENT = "syslog_client"
    SYSLOG_CA = "syslog_ca"


class CertHashEnum(str, Enum):
    SHA_256 = "SHA-256"
    SHA_384 = "SHA-384"
    SHA_512 = "SHA-512"


class SharedSecretTypeEnum(str, Enum):
    # the strongSwan shared-secret types the appliance can use
    PPK = "PPK"


class CsrSignedRequestModel(BaseModel):
    id: str = Field(description="Unique ID for the CSR")
    fingerprint: str = Field(description="Private Key Fingerprint")
    cert_data: str = Field(description="PEM formatted Public Certificate Data")
    usage: CertUsageEnum = Field(
        description="Certificate Usage",
        default=CertUsageEnum.IPSEC,
    )


class CsrUuidModel(BaseModel):
    id: str = Field(description="Unique ID for the CSR")


class CsrResponseModel(CsrUuidModel):
    fingerprint: str = Field(description="Private Key Fingerprint")
    csr_data: str = Field(description="PEM formatted Certificate Signing Request")
    # Defaulted so a newer client still parses the response of an appliance
    # that predates the field.
    block_private_key_export: bool = Field(
        description="Set when this CSR's private key must never be exported from the appliance",
        default=False,
    )


class CertSigningRequestModel(BaseModel):
    alg_type: str = Field(
        description="Private Key Algorithm Type", examples=["RSA", "EC", "ML-DSA", "SLH-DSA", "COMPOSITE"], default="RSA"
    )
    key_size: int | None = Field(
        description="Key Size for RSA Requests", examples=[4096], default=4096
    )
    curve: str | None = Field(
        description="Curve Name for Elliptic Curve Requests",
        examples=["secp384r1"],
        default="secp384r1",
    )
    parameter_set: str | None = Field(
        description=(
            "Parameter set for ML-DSA, SLH-DSA or composite requests. A composite request"
            " (alg_type COMPOSITE) names the combination, for example MLDSA65-ECDSA-P256;"
            " GET /api/ipsec/v1/ike/signatures lists those this gateway offers."
        ),
        examples=["ML-DSA-65", "SLH-DSA-SHA2-128f", "MLDSA65-ECDSA-P256"],
        default=None,
    )
    hash: CertHashEnum | None = Field(
        description=(
            "Hash Algorithm. Defaults to SHA-384 when omitted. Must be omitted"
            " (or null) for ML-DSA, SLH-DSA and composite requests, which sign without a separate hash."
        ),
        default=None,
    )

    cn: str = Field(description="Common Name", examples=["user.org"])
    country: str = Field(description="Country Name", examples=["US"])
    locality: str = Field(description="Locality Name", examples=["Los Angeles"])
    organization: str = Field(
        description="Organization Name", examples=["Quantum eMotion"]
    )
    organization_unit: str = Field(
        description="Organizational Unit Name", examples=["Marketing"]
    )
    state: str = Field(description="State Name", examples=["California"])
    dns_names: list[str] = Field(
        description="DNS Name for Subject Alternative Name",
        examples=["user.org"],
        default=[],
    )
    ip_addrs: list[str] = Field(
        description="IP Address for Subject Alternative Name",
        examples=["1.2.3.4"],
        default=[],
    )
    validity_days: int = Field(
        description="Validity in Days", examples=[3650], default=3650
    )
    # strict: only a JSON true sets it, never a truthy 1, "yes" or "on".
    block_private_key_export: bool = Field(
        description=(
            "Set true to keep the private key made for this CSR from ever being"
            " exported from the appliance. It cannot be changed after the CSR is created."
        ),
        default=False,
        strict=True,
    )


class KeyLoadedInfoModel(BaseModel):
    key_id: HexString | None = Field(
        description="Unique ID for the loaded key (different than KeyInfoModel.fingerprint)",
        default=None,
    )


class KeyFingerprint(BaseModel):
    fingerprint: HexString = Field(description="Unique Fingerprint")


class KeyInfoModel(KeyFingerprint, KeyLoadedInfoModel):
    algorithm: str | None = Field(
        description="Key Algorithm or Curve Name",
        examples=["RSA", "secp384r1", "ML-DSA-65"],
    )
    # Defaulted so a newer client still parses the response of an appliance
    # that predates the field.
    block_private_key_export: bool = Field(
        description="Set when this private key must never be exported from the appliance",
        default=False,
    )


class SharedSecretsModel(BaseModel):
    id: str = Field(
        description="Unique Identifier for Shared Secrets (PPKs, etc.)",
    )
    type: SharedSecretTypeEnum = Field(
        description="Type of Shared Secret",
        default=SharedSecretTypeEnum.PPK,
    )


class SharedSecretDataModel(SharedSecretsModel):
    data: HexString = Field(
        description="Hexadecimal Data String for Shared Secret or Postquantum Preshared Key (PPK, RFC 8784)",
        # 32-64 bytes: RFC 8784 section 6 asks for at least 256 bits
        min_length=64,
        max_length=128,
    )


class SSHPubKeyModel(BaseModel):
    data: str = Field(description="SSH Public Key Data")


class CertInfoModel(BaseModel):
    fingerprint: str = Field(description="Unique Fingerprint")
    id: str | None = Field(
        description="Certificate ID", examples=["CN=user.strongswan.org"], default=None
    )
    is_ca: bool | None = Field(
        description="Boolean set ``true`` if certificate is a CA"
    )
    usage: CertUsageEnum = Field(
        description="Certificate Usage",
        default=CertUsageEnum.IPSEC,
    )
    key_fingerprint: str | None = Field(
        description="Private Key Fingerprint", default=None
    )


class x509ExtensionsModel(BaseModel):
    name: str = Field(description="Extension Name")
    critical: bool = Field(description="Extension Critical")
    value: str = Field(description="Extension Value")


class CertDetailModel(BaseModel):
    # x509_details: str = Field(description="PEM formatted X.509 Certificate Information")
    fingerprint: str = Field(description="Unique Fingerprint")
    version: int = Field(
        description="X.509 Version - X.509 v3 (0x2), X.509 v1 (0x0)", examples=[0, 2]
    )
    issuer: str = Field(description=" Certificate Issuer")
    subject: str = Field(description="Certificate Subject")
    serial_number: str = Field(description="Certificate Serial Number")
    not_before: str = Field(description="Certificate Not Before")
    not_after: str = Field(description="Certificate Not After")
    public_key: str = Field(description="Certificate Public Key")
    signature_algorithm: str = Field(description="Certificate Signature Algorithm")
    signature_algorithm_parameters: str | None = Field(
        description="Certificate Signature Algorithm Parameters"
    )
    signature: str = Field(description="Certificate Signature")
    signature_hash_algorithm: str | None = Field(
        description="Certificate Signature Hash Algorithm"
    )
    extensions_count: int = Field(description="Certificate Extensions Count")
    extensions: List[x509ExtensionsModel] = Field(description="Certificate Extensions")
    key_fingerprint: str | None = Field(
        description="Private Key Fingerprint", default=None
    )


class TLSReloadModel(BaseModel):
    client: bool = True
    server: bool = True


class SSLVerifClientEnum(str, Enum):
    VERIFY_ON = "on"
    VERIFY_OFF = "off"


class TLSConfigModel(BaseModel):
    ssl_verify_client: SSLVerifClientEnum = Field(
        description="Verify Client Certificate (Mutual TLS Authentication)",
        examples=["on", "off"],
        default=SSLVerifClientEnum.VERIFY_OFF,
    )
    ssl_verify_depth: int = Field(
        description="Maximum Certificate Depth", examples=[1, 2], default=2
    )
