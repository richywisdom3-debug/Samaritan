"""Image attachments: validation, isolation and report integration.

These tests exist because an attachment is the one place untrusted bytes enter the
workspace. Each case below is a way that could go wrong in production.
"""

from __future__ import annotations

import base64
import io
import tempfile
from pathlib import Path

import pytest

from samaritan.database import open_database
from samaritan.errors import NotFoundError, ValidationError
from samaritan.media import ImageStore, normalize, sniff


def _png(width: int = 40, height: int = 30, metadata: bytes | None = None) -> bytes:
    from PIL import Image
    from PIL.PngImagePlugin import PngInfo

    image = Image.new("RGBA", (width, height), (10, 120, 200, 255))
    buffer = io.BytesIO()
    info = PngInfo()
    if metadata:
        info.add_text("Comment", "secret-location")
    image.save(buffer, format="PNG", pnginfo=info)
    return buffer.getvalue()


@pytest.fixture()
def store():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        db = open_database(root / "samaritan.db")
        # Windows cannot delete the temp tree while SQLite still holds the file open.
        db.insert(
            "projects",
            {"id": "prj_test", "name": "t", "description": "", "created_at": "now", "updated_at": "now"},
        )
        db.insert(
            "audits",
            {
                "id": "aud_test",
                "project_id": "prj_test",
                "name": "a",
                "status": "created",
                "created_at": "now",
                "updated_at": "now",
            },
        )
        try:
            yield ImageStore(root / "artifacts" / "images", db), db
        finally:
            db.close()


def test_png_roundtrip_records_real_dimensions(store):
    images, db = store
    row = images.add("aud_test", None, "shot.png", _png(64, 48), label="Proof")
    assert row["width"] == 64 and row["height"] == 48
    assert row["mime"] == "image/png"
    assert row["label"] == "Proof"
    _, data = images.read(row["id"])
    assert sniff(data) == "PNG"


def test_content_type_and_extension_are_not_trusted(store):
    images, _ = store
    # HTML renamed to .png with a lying label must be refused: the bytes decide.
    with pytest.raises(ValidationError, match="not a recognised image"):
        images.add("aud_test", None, "innocent.png", b"<html><script>alert(1)</script></html>")


def test_svg_is_refused(store):
    images, _ = store
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    with pytest.raises(ValidationError):
        images.add("aud_test", None, "vector.svg", svg)


def test_metadata_is_stripped(store):
    images, _ = store
    row = images.add("aud_test", None, "exif.png", _png(metadata=b"yes"))
    _, data = images.read(row["id"])
    assert b"secret-location" not in data
    assert b"Comment" not in data


def test_oversized_upload_is_refused(store, monkeypatch):
    images, _ = store
    import samaritan.media as media

    monkeypatch.setattr(media, "MAX_BYTES", 50)
    with pytest.raises(ValidationError, match="above the"):
        images.add("aud_test", None, "big.png", _png(200, 200))


def test_empty_upload_is_refused(store):
    images, _ = store
    with pytest.raises(ValidationError, match="empty"):
        images.add("aud_test", None, "empty.png", b"")


def test_tampered_file_fails_integrity_check(store):
    images, _ = store
    row = images.add("aud_test", None, "shot.png", _png())
    target = Path(row["path"]) if "path" in row else None
    stored = images.get(row["id"])
    target = Path(stored["path"])
    target.write_bytes(_png(80, 80))
    with pytest.raises(ValidationError, match="integrity"):
        images.read(row["id"])


def test_generated_name_ignores_hostile_filename(store):
    images, _ = store
    row = images.add("aud_test", None, "../../../evil.png", _png())
    stored = images.get(row["id"])
    assert Path(stored["path"]).parent == (images.root)
    assert stored["path"].endswith(".png")


def test_missing_file_is_reported_not_faked(store):
    images, _ = store
    row = images.add("aud_test", None, "shot.png", _png())
    Path(images.get(row["id"])["path"]).unlink()
    with pytest.raises(NotFoundError):
        images.read(row["id"])


def test_delete_removes_row_and_file(store):
    images, _ = store
    row = images.add("aud_test", None, "shot.png", _png())
    path = Path(images.get(row["id"])["path"])
    images.remove(row["id"])
    assert not path.exists()
    assert images.list_for_audit("aud_test") == []


def test_normalize_rejects_bad_base64_shapes(store):
    with pytest.raises(ValidationError, match="not a recognised image"):
        normalize(base64.b64decode(base64.b64encode(b"not an image at all")))
