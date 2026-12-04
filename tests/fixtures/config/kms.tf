# Fixture: Terraform key resources.
resource "aws_kms_key" "signing" {
  description              = "code signing"
  customer_master_key_spec = "RSA_3072" # expect: rsa:3072
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "default" { # expect: aes:256
  description = "default symmetric key"
}

resource "aws_kms_key" "pq" {
  key_spec  = "ML_DSA_87" # expect: ml-dsa
  key_usage = "SIGN_VERIFY"
}

resource "google_kms_crypto_key" "gcp" {
  name = "gcp-key"
  version_template {
    algorithm = "EC_SIGN_P256_SHA256" # expect: ecdsa:256
  }
}

resource "azurerm_key_vault_key" "az" {
  name     = "az-key"
  key_type = "RSA-HSM" # expect: rsa:2048
  key_size = 2048
}

resource "tls_private_key" "ssh" {
  algorithm = "ED25519" # expect: eddsa
}
