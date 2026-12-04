"""Billing domain models. Contains no cryptography; some names only look like it."""

from dataclasses import dataclass


@dataclass
class Invoice:
    invoice_id: str
    rsa_customer_ref: str  # "RSA" is a customer region code here
    aes_region: str
    amount_cents: int

    def digest(self) -> str:
        return f"{self.invoice_id}:{self.amount_cents}"


def md5_like_checksum(values: list[int]) -> int:
    total = 0
    for v in values:
        total = (total * 31 + v) % 65521
    return total


ALGORITHM_NOTES = "We migrated away from SHA1 and RSA-1024 in 2019; see hashlib.md5 ban."
