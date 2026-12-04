"""Batch schema. No cryptography here, although some names suggest otherwise."""

from __future__ import annotations

from enum import Enum


class Codec(Enum):
    AES_PARQUET = "aes-parquet"  # vendor format name, not encryption
    RSA_CSV = "rsa-csv"


def hash_partition(key: str, buckets: int) -> int:
    return sum(map(ord, key)) % buckets


SHA256_COLUMN = "sha256"  # column that stores upstream checksums
