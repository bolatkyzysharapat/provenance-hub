from abc import ABC, abstractmethod
import json
from app.patterns.creational import ProvenanceCertificate
from app.patterns.structural import BaseContent, ContentComponent, HashStampDecorator, MetadataWatermarkDecorator


class ProtectionStrategy(ABC):
    """Strategy: selects protection pipeline based on user mode."""

    name: str
    description: str

    @abstractmethod
    def build_pipeline(self, cert_id: str, author_name: str, license_type: str) -> tuple[ContentComponent, str]:
        raise NotImplementedError


class QuickHashStrategy(ProtectionStrategy):
    name = "quick_hash"
    description = "Fast SHA-256 registration without modifying file content"

    def build_pipeline(self, cert_id: str, author_name: str, license_type: str) -> tuple[ContentComponent, str]:
        payload = json.dumps({"cert_id": cert_id, "author": author_name, "mode": "quick_hash"})
        pipeline = HashStampDecorator(BaseContent())
        return pipeline, payload


class SteganoProvenanceStrategy(ProtectionStrategy):
    name = "provenance_tag"
    description = "Embeds provenance tag into artifact + registers SHA-256"

    def build_pipeline(self, cert_id: str, author_name: str, license_type: str) -> tuple[ContentComponent, str]:
        payload = json.dumps(
            {"cert_id": cert_id, "author": author_name, "license": license_type, "mode": "provenance_tag"}
        )
        pipeline = MetadataWatermarkDecorator(HashStampDecorator(BaseContent()))
        return pipeline, payload


STRATEGIES: dict[str, ProtectionStrategy] = {
    "quick_hash": QuickHashStrategy(),
    "provenance_tag": SteganoProvenanceStrategy(),
}


class ProvenanceObserver(ABC):
    """Observer: reacts to provenance registration and verification events."""

    @abstractmethod
    def on_event(self, event_type: str, details: str) -> None:
        raise NotImplementedError


class AuditLogObserver(ProvenanceObserver):
    def __init__(self, log_callback=None) -> None:
        self.events: list[dict[str, str]] = []
        self._log_callback = log_callback

    def on_event(self, event_type: str, details: str) -> None:
        self.events.append({"event": event_type, "details": details})
        if self._log_callback is not None:
            self._log_callback(event_type, details)


class CertificateCommand(ABC):
    """Command: encapsulates a state change on a certificate with undo support."""

    @abstractmethod
    def execute(self, cert: ProvenanceCertificate) -> None:
        raise NotImplementedError

    @abstractmethod
    def undo(self, cert: ProvenanceCertificate) -> None:
        raise NotImplementedError


class ChangeLicenseCommand(CertificateCommand):
    def __init__(self, new_license: str) -> None:
        self._new_license = new_license
        self._previous_license: str | None = None

    def execute(self, cert: ProvenanceCertificate) -> None:
        self._previous_license = cert.license_type
        cert.license_type = self._new_license
        cert.history.append(f"License changed from '{self._previous_license}' to '{self._new_license}'")

    def undo(self, cert: ProvenanceCertificate) -> None:
        if self._previous_license is not None:
            restored = self._previous_license
            current = cert.license_type
            cert.license_type = restored
            cert.history.append(f"Reverted license from '{current}' back to '{restored}'")