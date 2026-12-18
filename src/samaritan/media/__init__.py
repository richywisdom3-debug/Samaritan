"""Image attachments used as finding evidence.

Design rules:

* A file is an image only if it *decodes* as one. The client's filename, extension and
  Content-Type header are never trusted: an HTML or SVG payload renamed to ``.png`` is
  rejected here, so a stored attachment can never become a script the browser runs.
* Every accepted image is re-encoded from decoded pixels. The stored bytes therefore
  carry no EXIF/GPS/profile metadata and cannot be a polyglot file whose trailing bytes
  mean something to another parser. This is an OPSEC control, not a cosmetic one.
* Bounds are explicit: byte size, pixel count and dimension caps are all enforced before
  decoding, and Pillow's decompression-bomb guard is promoted to an error.
* Storage is confined to the workspace artifacts directory through ``resolve_within`` and
  the stored name is generated, so a hostile filename cannot traverse or collide.
* The sha256 recorded in the database is of the *stored* bytes, so integrity is verifiable
  even though the original upload was transformed.
"""

from __future__ import annotations

import base64
import io
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..database import Database
from ..errors import NotFoundError, ValidationError
from ..security.paths import resolve_within
from ..utils import new_id, sha256_bytes, utc_now

# Formats we accept. Deliberately excludes SVG (it is an XML document that can carry
# script) and anything Pillow cannot fully decode.
ALLOWED_FORMATS = {"PNG": "image/png", "JPEG": "image/jpeg", "GIF": "image/gif", "WEBP": "image/webp"}

MIME_BY_EXT = {"png": "image/png", "jpg": "image/jpeg", "gif": "image/gif", "webp": "image/webp"}
EXT_BY_MIME = {v: k for k, v in MIME_BY_EXT.items()}
EXT_BY_MIME["image/jpeg"] = "jpg"

MAX_BYTES = 12_000_000  # 12 MB per attachment
MAX_PIXELS = 40_000_000  # generous for a screenshot, small enough to decode safely
MAX_SIDE = 12_000  # px on the longest edge

_MAGIC = (
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"GIF87a", "GIF"),
    (b"GIF89a", "GIF"),
)


def sniff(data: bytes) -> str:
    """Identify a format from magic bytes only; returns "" when unrecognised."""
    for magic, fmt in _MAGIC:
        if data.startswith(magic):
            return fmt
    if len(data) > 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    return ""


@dataclass
class IngestedImage:
    data: bytes
    mime: str
    extension: str
    width: int
    height: int
    source_format: str


def _load_pillow() -> Any:
    try:
        from PIL import Image
    except ImportError as exc:  # pragma: no cover - declared dependency
        raise ValidationError(
            "Image attachments need Pillow, which is not installed: pip install pillow"
        ) from exc
    return Image


def normalize(data: bytes) -> IngestedImage:
    """Validate arbitrary bytes as an image and return metadata-clean pixels."""
    if not data:
        raise ValidationError("The uploaded file is empty")
    if len(data) > MAX_BYTES:
        raise ValidationError(
            f"Image is {len(data)} bytes, above the {MAX_BYTES} byte limit"
        )
    declared = sniff(data)
    if not declared:
        raise ValidationError(
            "File is not a recognised image. Accepted: PNG, JPEG, GIF, WEBP. "
            "SVG is refused because it can carry script."
        )
    Image = _load_pillow()
    # Promote Pillow's bomb warning to a hard error so a small upload cannot expand into
    # gigabytes of pixel buffer during decode.
    import warnings

    previous_limit = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            try:
                probe = Image.open(io.BytesIO(data))
                probe.verify()
            except Image.DecompressionBombWarning as exc:
                raise ValidationError(
                    f"Image exceeds the {MAX_PIXELS} pixel safety limit"
                ) from exc
            except ValidationError:
                raise
            except Exception as exc:
                raise ValidationError(f"File is not a decodable image: {exc}") from exc
            source_format = probe.format or declared
            if source_format not in ALLOWED_FORMATS:
                raise ValidationError(f"Unsupported image format: {source_format}")
            # verify() leaves the object unusable; reopen to reach the pixels.
            image = Image.open(io.BytesIO(data))
            image.load()
            width, height = image.size
            if width <= 0 or height <= 0:
                raise ValidationError("Image has no pixels")
            if max(width, height) > MAX_SIDE:
                raise ValidationError(
                    f"Image is {width}x{height}, above the {MAX_SIDE}px side limit"
                )
            if width * height > MAX_PIXELS:
                raise ValidationError(f"Image exceeds the {MAX_PIXELS} pixel safety limit")

            # Re-encode from pixels: this discards EXIF, ICC profiles, comments and any
            # trailing payload the original container may have carried.
            #
            # Output format follows the source so evidence stays faithful. A screenshot of
            # a crash, a transaction hash or a console error must not pick up JPEG
            # artifacts: lossy re-encoding can make small text unreadable, which would
            # weaken the very thing the attachment exists to prove. JPEG is used only
            # when the source was already JPEG, so nothing further is lost.
            has_alpha = image.mode in {"RGBA", "LA"} or (
                image.mode == "P" and "transparency" in image.info
            )
            if source_format == "JPEG":
                canvas = Image.new("RGB", (width, height))
                canvas.paste(image.convert("RGB"), (0, 0))
                buffer = io.BytesIO()
                # quality=95 with no chroma subsampling keeps small text legible.
                canvas.save(buffer, format="JPEG", quality=95, subsampling=0, optimize=True)
                mime, extension = "image/jpeg", "jpg"
            elif has_alpha:
                canvas = Image.new("RGBA", (width, height))
                canvas.paste(image.convert("RGBA"), (0, 0))
                buffer = io.BytesIO()
                canvas.save(buffer, format="PNG", optimize=True)
                mime, extension = "image/png", "png"
            else:
                # PNG, GIF and WEBP sources stay lossless as PNG. An animated GIF is
                # flattened by load(); keeping it PNG loses only the animation, not the
                # fidelity of the frame that was kept.
                canvas = Image.new("RGB", (width, height))
                canvas.paste(image.convert("RGB"), (0, 0))
                buffer = io.BytesIO()
                canvas.save(buffer, format="PNG", optimize=True)
                mime, extension = "image/png", "png"
    finally:
        Image.MAX_IMAGE_PIXELS = previous_limit
    clean = buffer.getvalue()
    if len(clean) > MAX_BYTES:
        raise ValidationError(
            f"Processed image is {len(clean)} bytes, above the {MAX_BYTES} byte limit"
        )
    return IngestedImage(
        data=clean,
        mime=mime,
        extension=extension,
        width=width,
        height=height,
        source_format=source_format,
    )


class ImageStore:
    """Persist validated images as finding attachments."""

    def __init__(self, root: Path, db: Database) -> None:
        self.root = Path(root)
        self.db = db

    def _dir(self) -> Path:
        return self.root

    def add(
        self,
        audit_id: str,
        finding_id: str | None,
        filename: str,
        data: bytes,
        label: str = "",
    ) -> dict[str, Any]:
        self.db.require("audits", audit_id)
        if finding_id:
            finding = self.db.require("findings", finding_id)
            if finding["audit_id"] != audit_id:
                raise ValidationError("Finding does not belong to this audit")
        cleaned = normalize(data)
        image_id = new_id("img")
        # Generated name: the uploaded filename is recorded as a label only, so it can
        # never influence where the file lands.
        target = resolve_within(
            self._dir(), f"{image_id}.{cleaned.extension}", must_exist=False
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(cleaned.data)
        digest = sha256_bytes(cleaned.data)
        safe_label = (label or Path(filename).name or "image").strip()[:120]
        self.db.insert(
            "attachments",
            {
                "id": image_id,
                "audit_id": audit_id,
                "finding_id": finding_id or "",
                "label": safe_label,
                "filename": Path(filename).name[:160],
                "mime": cleaned.mime,
                "width": cleaned.width,
                "height": cleaned.height,
                "size": len(cleaned.data),
                "sha256": digest,
                "path": str(target),
                "created_at": utc_now(),
            },
        )
        self.db.record_event(
            "attachment",
            image_id,
            "added",
            {"label": safe_label, "sha256": digest, "mime": cleaned.mime},
            audit_id=audit_id,
        )
        return self.get(image_id)

    def get(self, image_id: str) -> dict[str, Any]:
        row = self.db.query_one("SELECT * FROM attachments WHERE id = ?", (image_id,))
        if row is None:
            raise NotFoundError(f"Image not found: {image_id}")
        return row

    def list_for_finding(self, finding_id: str) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT id, finding_id, label, filename, mime, width, height, size, sha256, "
            "created_at FROM attachments WHERE finding_id = ? ORDER BY rowid",
            (finding_id,),
        )

    def list_for_audit(self, audit_id: str) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT id, finding_id, label, filename, mime, width, height, size, sha256, "
            "created_at FROM attachments WHERE audit_id = ? ORDER BY rowid",
            (audit_id,),
        )

    def read(self, image_id: str) -> tuple[dict[str, Any], bytes]:
        row = self.get(image_id)
        path = Path(row["path"])
        try:
            resolved = path.resolve()
            base = self._dir().resolve()
        except OSError as exc:
            raise NotFoundError(f"Image file is unavailable: {image_id}") from exc
        if base != resolved and base not in resolved.parents:
            # The row was tampered with to point outside the workspace.
            raise NotFoundError(f"Image file is unavailable: {image_id}")
        if not resolved.is_file():
            raise NotFoundError(f"Image file is missing from disk: {image_id}")
        data = resolved.read_bytes()
        if sha256_bytes(data) != row["sha256"]:
            raise ValidationError(
                f"Image {image_id} failed its integrity check; the stored bytes changed"
            )
        return row, data

    def data_uri(self, image_id: str) -> str:
        row, data = self.read(image_id)
        return f"data:{row['mime']};base64,{base64.b64encode(data).decode('ascii')}"

    def remove(self, image_id: str) -> None:
        row = self.get(image_id)
        path = Path(row["path"])
        if path.is_file():
            path.unlink()
        self.db.execute("DELETE FROM attachments WHERE id = ?", (image_id,))
        self.db.record_event(
            "attachment", image_id, "removed", {"label": row["label"]},
            audit_id=row["audit_id"],
        )
