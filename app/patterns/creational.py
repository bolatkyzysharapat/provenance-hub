from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import uuid


@dataclass
class ProvenanceCertificate:
    cert_id: str
    title: str
    author_name: str
    asset_type: str
    license_type: str
    original_filename: str
    protected_filename: str
    original_sha256: str
    protected_sha256: str
    watermark_payload: str
    created_at: str
    derived_from: str = ""
    conflict_flag: bool = False
    history: list[str] = field(default_factory=list)


class AssetHandler(ABC):
    """Factory Method: product interface for different content types."""

    asset_type: str = "generic"

    @abstractmethod
    def compute_digest(self, data: bytes) -> str:
        raise NotImplementedError


class ImageAssetHandler(AssetHandler):
    asset_type = "image"

    def compute_digest(self, data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()


class DocumentAssetHandler(AssetHandler):
    asset_type = "document"

    def compute_digest(self, data: bytes) -> str:
        normalized = b"DOC:" + data.replace(b"\r\n", b"\n")
        return hashlib.sha256(normalized).hexdigest()


class AssetHandlerFactory:
    """Factory Method creator selecting handler by file extension."""

    IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}

    @classmethod
    def create_handler(cls, filename: str) -> AssetHandler:
        lower = filename.lower()
        if any(lower.endswith(ext) for ext in cls.IMAGE_EXTENSIONS):
            return ImageAssetHandler()
        return DocumentAssetHandler()


class ProvenanceCertificateBuilder:
    """Builder: step-by-step construction of a provenance certificate."""

    def __init__(self) -> None:
        self._cert_id = f"CP-{uuid.uuid4().hex[:8].upper()}"
        self._title = "Untitled Work"
        self._author_name = "Anonymous Author"
        self._asset_type = "document"
        self._license_type = "All Rights Reserved"
        self._original_filename = ""
        self._protected_filename = ""
        self._original_sha256 = ""
        self._protected_sha256 = ""
        self._watermark_payload = ""
        self._created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        self._derived_from = ""
        self._conflict_flag = False
        self._history: list[str] = []

    @property
    def cert_id(self) -> str:
        return self._cert_id

    def set_metadata(self, title: str, author_name: str, license_type: str) -> "ProvenanceCertificateBuilder":
        self._title = title.strip() or "Untitled Work"
        self._author_name = author_name.strip() or "Anonymous Author"
        self._license_type = license_type.strip() or "All Rights Reserved"
        return self

    def set_files(
        self,
        asset_type: str,
        original_filename: str,
        protected_filename: str,
    ) -> "ProvenanceCertificateBuilder":
        self._asset_type = asset_type
        self._original_filename = original_filename
        self._protected_filename = protected_filename
        return self

    def set_cryptography(
        self,
        original_sha256: str,
        protected_sha256: str,
        watermark_payload: str,
    ) -> "ProvenanceCertificateBuilder":
        self._original_sha256 = original_sha256
        self._protected_sha256 = protected_sha256
        self._watermark_payload = watermark_payload
        return self

    def set_lineage(self, derived_from: str, conflict_flag: bool = False) -> "ProvenanceCertificateBuilder":
        self._derived_from = derived_from.strip().upper()
        self._conflict_flag = conflict_flag
        return self

    def add_log(self, entry: str) -> "ProvenanceCertificateBuilder":
        self._history.append(entry)
        return self

    def build(self) -> ProvenanceCertificate:
        if not self._original_sha256 or not self._protected_sha256:
            raise ValueError("SHA-256 digests are required to build a certificate.")
        return ProvenanceCertificate(
            cert_id=self._cert_id,
            title=self._title,
            author_name=self._author_name,
            asset_type=self._asset_type,
            license_type=self._license_type,
            original_filename=self._original_filename,
            protected_filename=self._protected_filename,
            original_sha256=self._original_sha256,
            protected_sha256=self._protected_sha256,
            watermark_payload=self._watermark_payload,
            created_at=self._created_at,
            derived_from=self._derived_from,
            conflict_flag=self._conflict_flag,
            history=list(self._history),
        )