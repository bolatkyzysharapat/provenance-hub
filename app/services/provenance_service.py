from pathlib import Path
from werkzeug.utils import secure_filename
from app.database import (
    delete_certificate_record,
    get_certificate,
    get_certificate_files,
    list_certificates,
    log_event,
    save_certificate,
)
from app.patterns.behavioral import (
    AuditLogObserver,
    ChangeLicenseCommand,
    ProvenanceObserver,
    STRATEGIES,
)
from app.patterns.creational import (
    AssetHandlerFactory,
    ProvenanceCertificate,
    ProvenanceCertificateBuilder,
)
from app.patterns.structural import VerificationFacade


class ProvenanceService:
    def __init__(self, db_path: Path, originals_dir: Path, protected_dir: Path) -> None:
        self.db_path = Path(db_path)
        self.originals_dir = Path(originals_dir)
        self.protected_dir = Path(protected_dir)
        self.facade = VerificationFacade()
        self._observers: list[ProvenanceObserver] = [
            AuditLogObserver(log_callback=lambda ev, det: log_event(self.db_path, ev, det))
        ]
        self._command_stacks: dict[str, list[ChangeLicenseCommand]] = {}

    def notify(self, event_type: str, details: str) -> None:
        for obs in self._observers:
            obs.on_event(event_type, details)

    @staticmethod
    def _safe_unlink(base_dir: Path, filename: str | None) -> None:
        if not filename:
            return
        safe_name = Path(filename).name
        base_resolved = base_dir.resolve()
        target = (base_resolved / safe_name).resolve()
        if target.parent == base_resolved and target.exists() and target.is_file():
            target.unlink()

    def protect_file(
        self,
        raw_filename: str,
        file_bytes: bytes,
        title: str,
        author_name: str,
        license_type: str,
        strategy_key: str,
        derived_from: str = "",
    ) -> ProvenanceCertificate:
        safe_name = secure_filename(raw_filename) or "artifact.bin"
        handler = AssetHandlerFactory.create_handler(safe_name)
        original_sha256 = handler.compute_digest(file_bytes)

        existing_certs = list_certificates(self.db_path)
        conflict_flag = False
        for existing in existing_certs:
            if (
                original_sha256 == existing.original_sha256
                and existing.author_name.strip().lower() != author_name.strip().lower()
            ):
                conflict_flag = True
                self.notify(
                    "OWNERSHIP_CONFLICT",
                    f"Digest matches {existing.cert_id} ({existing.author_name}), submitted by '{author_name}'",
                )
                break

        strategy = STRATEGIES.get(strategy_key, STRATEGIES["provenance_tag"])
        builder = ProvenanceCertificateBuilder()
        cert_id = builder.cert_id
        pipeline, payload = strategy.build_pipeline(cert_id, author_name, license_type)
        artifact = pipeline.apply(safe_name, file_bytes, payload)

        protected_name = f"{cert_id}_{artifact.filename}"
        original_path = self.originals_dir / f"{cert_id}_{safe_name}"
        protected_path = self.protected_dir / protected_name
        original_path.write_bytes(file_bytes)
        protected_path.write_bytes(artifact.data)

        cert = (
            builder.set_metadata(title, author_name, license_type)
            .set_files(handler.asset_type, safe_name, protected_name)
            .set_cryptography(original_sha256, artifact.sha256, artifact.watermark_payload)
            .set_lineage(derived_from=derived_from, conflict_flag=conflict_flag)
            .add_log(f"Created certificate ({strategy.name}): layers {', '.join(artifact.layers)}")
            .build()
        )
        if derived_from:
            cert.history.append(f"Linked as derived from certificate {cert.derived_from}")
        if conflict_flag:
            cert.history.append("Flagged: possible ownership conflict with an existing hash")

        save_certificate(self.db_path, cert)
        self.notify("REGISTERED", f"Registered {cert.cert_id} ('{cert.title}') by {cert.author_name}")
        return cert

    def verify_file(self, raw_filename: str, file_bytes: bytes) -> dict:
        certs = list_certificates(self.db_path)
        result = self.facade.verify(
            raw_filename or "check.bin",
            file_bytes,
            certs,
            originals_dir=self.originals_dir,
        )
        if result["status"] == "NEAR_DUPLICATE" and result["near_matches"]:
            top = result["near_matches"][0]
            self.notify(
                "NEAR_DUPLICATE",
                f"'{raw_filename}' resembles {top['cert'].cert_id} ({top['similarity']}% similarity)",
            )
        else:
            self.notify("VERIFIED", f"Verified '{raw_filename}': status {result['status']}")
        return result

    def update_license(self, cert_id: str, new_license: str) -> ProvenanceCertificate | None:
        cert = get_certificate(self.db_path, cert_id)
        if not cert:
            return None
        cmd = ChangeLicenseCommand(new_license)
        cmd.execute(cert)
        self._command_stacks.setdefault(cert_id, []).append(cmd)
        save_certificate(self.db_path, cert)
        self.notify("LICENSE_UPDATED", f"{cert.cert_id}: {cert.history[-1]}")
        return cert

    def undo_last_action(self, cert_id: str) -> ProvenanceCertificate | None:
        cert = get_certificate(self.db_path, cert_id)
        if not cert:
            return None
        stack = self._command_stacks.get(cert_id, [])
        if not stack:
            return cert
        cmd = stack.pop()
        cmd.undo(cert)
        save_certificate(self.db_path, cert)
        self.notify("UNDO", f"{cert.cert_id}: {cert.history[-1]}")
        return cert

    def delete_certificate(self, cert_id: str) -> dict | None:
        record = get_certificate_files(self.db_path, cert_id)
        if not record:
            return None

        orig_fname = record.get("original_filename")
        prot_fname = record.get("protected_filename")
        if orig_fname:
            self._safe_unlink(self.originals_dir, f"{cert_id}_{orig_fname}")
        self._safe_unlink(self.protected_dir, prot_fname)

        deleted = delete_certificate_record(self.db_path, cert_id)
        if not deleted:
            return None

        self._command_stacks.pop(cert_id, None)
        title = record.get("title", "")
        self.notify("DELETED", f"Deleted certificate {cert_id} ('{title}') and associated artifacts")
        return record