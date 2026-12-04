resource "azurerm_key_vault_key" "signing" {
  name         = "signing"
  key_vault_id = var.vault_id
  key_type     = "RSA-HSM"
  key_size     = 4096
  key_opts     = ["sign", "verify"]
}

resource "google_kms_crypto_key" "legacy" {
  name     = "legacy"
  key_ring = var.ring
  purpose  = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "EC_SIGN_P256_SHA256"
  }
}

resource "tls_private_key" "bootstrap" {
  algorithm = "ED25519"
}
