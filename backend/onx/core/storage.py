"""Object storage abstraction (local filesystem or S3-compatible)."""
from __future__ import annotations

import os
import re
from pathlib import Path

from onx.config import get_settings

_KEY_RE = re.compile(r"^[A-Za-z0-9._/-]{1,512}$")


def _check_key(key: str) -> str:
    if not _KEY_RE.match(key) or ".." in key or key.startswith("/"):
        raise ValueError("invalid storage key")
    return key


class LocalStorage:
    def __init__(self, root: str) -> None:
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        p = (self.root / _check_key(key)).resolve()
        if self.root not in p.parents:
            raise ValueError("invalid storage key")
        return p

    def put(self, key: str, data: bytes) -> None:
        p = self._path(key)
        if p.exists():
            raise FileExistsError("objects are write-once")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        os.chmod(p, 0o440)

    def get(self, key: str) -> bytes:
        return self._path(key).read_bytes()

    def exists(self, key: str) -> bool:
        return self._path(key).exists()

    def healthy(self) -> bool:
        import os
        self.root.mkdir(parents=True, exist_ok=True)
        return os.access(self.root, os.W_OK)


class S3Storage:
    def __init__(self) -> None:
        import boto3  # optional dependency
        s = get_settings()
        self.bucket = s.s3_bucket
        self.client = boto3.client("s3", endpoint_url=s.s3_endpoint, aws_access_key_id=s.s3_access_key,
                                   aws_secret_access_key=s.s3_secret_key)

    def put(self, key: str, data: bytes) -> None:
        if self.exists(key):
            raise FileExistsError("objects are write-once")
        self.client.put_object(Bucket=self.bucket, Key=_check_key(key), Body=data)

    def get(self, key: str) -> bytes:
        return self.client.get_object(Bucket=self.bucket, Key=_check_key(key))["Body"].read()

    def healthy(self) -> bool:
        try:
            self.client.head_bucket(Bucket=self.bucket)
            return True
        except Exception:
            return False

    def exists(self, key: str) -> bool:
        try:
            self.client.head_object(Bucket=self.bucket, Key=_check_key(key))
            return True
        except Exception:
            return False


_storage = None


def get_storage():
    global _storage
    if _storage is None:
        s = get_settings()
        _storage = S3Storage() if s.storage_backend == "s3" else LocalStorage(s.storage_path)
    return _storage


def reset_storage() -> None:
    global _storage
    _storage = None
