import os
import time

import pytest

from control_api.flows import BlobSpoolError, FileBlobSpool


def test_flow_blob_spool_verifies_content_and_removes_completed_blob(tmp_path):
    spool = FileBlobSpool(tmp_path / "flow-blobs", max_bytes=1024)
    staged = spool.stage(b"private payload")

    assert spool.read(
        staged["blob_id"], sha256=staged["sha256"], size=staged["size"],
    ) == b"private payload"
    assert (tmp_path / "flow-blobs").stat().st_mode & 0o777 == 0o700

    spool.delete(staged["blob_id"])
    with pytest.raises(BlobSpoolError, match="missing or expired"):
        spool.read(
            staged["blob_id"], sha256=staged["sha256"], size=staged["size"],
        )


def test_flow_blob_spool_rejects_tampering_and_prunes_expired_files(tmp_path):
    spool = FileBlobSpool(tmp_path / "flow-blobs", max_bytes=1024)
    staged = spool.stage(b"first")
    path = spool.root / f"{staged['blob_id']}.blob"
    path.write_bytes(b"other")
    with pytest.raises(BlobSpoolError, match="digest"):
        spool.read(staged["blob_id"], sha256=staged["sha256"], size=5)

    old = time.time() - 3600
    os.utime(path, (old, old))
    result = spool.prune(older_than_seconds=60)
    assert result == {"removed": 1, "removed_bytes": 5}


def test_flow_blob_spool_enforces_size_limit(tmp_path):
    spool = FileBlobSpool(tmp_path / "flow-blobs", max_bytes=4)
    with pytest.raises(BlobSpoolError, match="size limit"):
        spool.stage(b"12345")
