from abc import ABC, abstractmethod
from dataclasses import dataclass
import hashlib
import io
import json
import re
from PIL import Image, PngImagePlugin
from app.patterns.creational import AssetHandlerFactory, ProvenanceCertificate


@dataclass
class ProtectedArtifact:
    filename: str
    data: bytes
    sha256: str
    layers: list[str]
    watermark_payload: str


def _tokenize_words(text: str) -> set[str]:
    cleaned = re.sub(r"[^\w\s]+", " ", text.lower(), flags=re.UNICODE)
    return {tok for tok in cleaned.split() if len(tok) > 1}


def compute_text_similarity(text_a: str, text_b: str) -> float:
    """Jaccard word overlap between two text snippets (0.0 to 1.0)."""
    words_a = _tokenize_words(text_a)
    words_b = _tokenize_words(text_b)
    if not words_a or not words_b:
        return 0.0
    return len(words_a & words_b) / len(words_a | words_b)


def estimate_ai_heuristic(filename: str, data: bytes) -> dict:
    """Transparent heuristic signal for AI-like text structure or minimal image metadata."""
    lower = filename.lower()
    if lower.endswith((".png", ".jpg", ".jpeg", ".webp")):
        has_rich_meta = False
        if lower.endswith(".png"):
            try:
                img = Image.open(io.BytesIO(data))
                has_rich_meta = len(img.info) > 1
            except Exception:
                has_rich_meta = False
        level = "Low" if has_rich_meta else "Medium"
        note = (
            "Image contains metadata chunks."
            if has_rich_meta
            else "Minimal image metadata detected (heuristic signal only, not proof)."
        )
        return {"level": level, "score": 25 if has_rich_meta else 55, "note": note}

    raw_text = data.decode("utf-8", errors="ignore").strip()
    if not raw_text:
        return {"level": "Low", "score": 10, "note": "Empty or non-text payload."}

    sentences = [s.strip() for s in re.split(r"[.!?]+", raw_text) if len(s.strip()) > 0]
    words = re.findall(r"[\w']+", raw_text, flags=re.UNICODE)
    avg_len = (len(words) / len(sentences)) if sentences else len(words)
    unique_ratio = (len({w.lower() for w in words}) / len(words)) if words else 1.0

    score = 20
    reasons: list[str] = []
    if 14.0 <= avg_len <= 28.0 and len(sentences) >= 2:
        score += 25
        reasons.append(f"even sentence length (~{avg_len:.1f} words)")
    if unique_ratio < 0.62 and len(words) >= 25:
        score += 20
        reasons.append("repetitive lexical structure")
    if re.search(r"\b(furthermore|moreover|in conclusion|delve|tapestry|testament)\b", raw_text.lower()):
        score += 15
        reasons.append("common template phrasing")

    score = min(score, 90)
    level = "High" if score >= 65 else ("Medium" if score >= 40 else "Low")
    detail = ", ".join(reasons) if reasons else "natural variance in phrasing"
    return {
        "level": level,
        "score": score,
        "note": f"Heuristic indicator ({detail}) — probabilistic signal only, not definitive proof.",
    }


class ContentComponent(ABC):
    """Structural component interface for wrapping content with protection layers."""

    @abstractmethod
    def apply(self, filename: str, data: bytes, watermark_payload: str) -> ProtectedArtifact:
        raise NotImplementedError


class BaseContent(ContentComponent):
    def apply(self, filename: str, data: bytes, watermark_payload: str) -> ProtectedArtifact:
        digest = hashlib.sha256(data).hexdigest()
        return ProtectedArtifact(
            filename=filename,
            data=data,
            sha256=digest,
            layers=["BaseContent"],
            watermark_payload="",
        )


class ContentDecorator(ContentComponent):
    def __init__(self, wrapped: ContentComponent) -> None:
        self._wrapped = wrapped

    def apply(self, filename: str, data: bytes, watermark_payload: str) -> ProtectedArtifact:
        return self._wrapped.apply(filename, data, watermark_payload)


class HashStampDecorator(ContentDecorator):
    """Adds canonical SHA-256 verification stamp to the artifact record."""

    def apply(self, filename: str, data: bytes, watermark_payload: str) -> ProtectedArtifact:
        artifact = super().apply(filename, data, watermark_payload)
        artifact.layers.append("SHA-256 Stamp")
        return artifact


class MetadataWatermarkDecorator(ContentDecorator):
    """Embeds provenance payload into PNG text chunks or appends a manifest block for text files."""

    def apply(self, filename: str, data: bytes, watermark_payload: str) -> ProtectedArtifact:
        artifact = super().apply(filename, data, watermark_payload)
        lower = filename.lower()

        if lower.endswith(".png"):
            img = Image.open(io.BytesIO(artifact.data))
            meta = PngImagePlugin.PngInfo()
            for k, v in img.info.items():
                if isinstance(k, str) and isinstance(v, str):
                    meta.add_text(k, v)
            meta.add_text("ProvenancePayload", watermark_payload)
            out = io.BytesIO()
            img.save(out, format="PNG", pnginfo=meta)
            artifact.data = out.getvalue()
        elif lower.endswith((".txt", ".md", ".csv", ".json", ".py", ".html")):
            footer = f"\n\n# PROVENANCE_TAG: {watermark_payload}\n".encode("utf-8")
            artifact.data = artifact.data + footer

        artifact.sha256 = hashlib.sha256(artifact.data).hexdigest()
        artifact.watermark_payload = watermark_payload
        artifact.layers.append("Embedded Provenance Tag")
        return artifact


def extract_embedded_payload(filename: str, data: bytes) -> str | None:
    """Reads embedded provenance payload from PNG metadata or text manifest."""
    lower = filename.lower()
    if lower.endswith(".png"):
        try:
            img = Image.open(io.BytesIO(data))
            payload = img.info.get("ProvenancePayload")
            return str(payload) if payload else None
        except Exception:
            return None

    text = data.decode("utf-8", errors="ignore")
    marker = "# PROVENANCE_TAG: "
    if marker in text:
        line = text.split(marker, 1)[1].splitlines()[0].strip()
        return line or None
    return None


class VerificationFacade:
    """Facade: simplifies multi-step verification, duplicate detection, diff summary, and AI heuristic."""

    def verify(
        self,
        filename: str,
        uploaded_bytes: bytes,
        certificates: list[ProvenanceCertificate],
        originals_dir=None,
    ) -> dict:
        handler = AssetHandlerFactory.create_handler(filename)
        uploaded_sha256 = hashlib.sha256(uploaded_bytes).hexdigest()
        normalized_digest = handler.compute_digest(uploaded_bytes)
        embedded_raw = extract_embedded_payload(filename, uploaded_bytes)
        ai_signal = estimate_ai_heuristic(filename, uploaded_bytes)

        embedded_cert_id = None
        if embedded_raw:
            try:
                parsed = json.loads(embedded_raw)
                embedded_cert_id = parsed.get("cert_id")
            except json.JSONDecodeError:
                embedded_cert_id = embedded_raw

        near_matches: list[dict] = []
        uploaded_text = uploaded_bytes.decode("utf-8", errors="ignore")
        if handler.asset_type == "document" and uploaded_text.strip():
            for cert in certificates:
                if originals_dir is not None:
                    orig_path = originals_dir / f"{cert.cert_id}_{cert.original_filename}"
                    if orig_path.exists():
                        orig_text = orig_path.read_bytes().decode("utf-8", errors="ignore")
                        sim = compute_text_similarity(uploaded_text, orig_text)
                        if sim >= 0.65:
                            near_matches.append({"cert": cert, "similarity": round(sim * 100, 1)})

        for cert in certificates:
            if uploaded_sha256 == cert.protected_sha256 or uploaded_sha256 == cert.original_sha256:
                return {
                    "status": "VERIFIED",
                    "uploaded_sha256": uploaded_sha256,
                    "certificate": cert,
                    "ai_signal": ai_signal,
                    "near_matches": near_matches,
                    "diff_summary": None,
                }

        for cert in certificates:
            if embedded_cert_id == cert.cert_id or cert.cert_id in (embedded_raw or ""):
                diff_summary = f"Byte length: {len(uploaded_bytes)} bytes."
                if originals_dir is not None:
                    orig_path = originals_dir / f"{cert.cert_id}_{cert.original_filename}"
                    if orig_path.exists():
                        orig_bytes = orig_path.read_bytes()
                        delta = len(uploaded_bytes) - len(orig_bytes)
                        diff_summary = f"Size delta vs original: {delta:+d} bytes ({len(uploaded_bytes)} vs {len(orig_bytes)} bytes)."
                return {
                    "status": "MODIFIED_WITH_TAG",
                    "uploaded_sha256": uploaded_sha256,
                    "normalized_digest": normalized_digest,
                    "certificate": cert,
                    "ai_signal": ai_signal,
                    "near_matches": near_matches,
                    "diff_summary": diff_summary,
                }

        status = "NEAR_DUPLICATE" if near_matches else "UNKNOWN"
        return {
            "status": status,
            "uploaded_sha256": uploaded_sha256,
            "certificate": near_matches[0]["cert"] if near_matches else None,
            "ai_signal": ai_signal,
            "near_matches": near_matches,
            "diff_summary": None,
        }