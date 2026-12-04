resource "aws_kms_key" "payments" {
  description              = "payments signing key"
  customer_master_key_spec = "RSA_3072"
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "default_data" {
  description = "uses the provider default key spec"
}

resource "google_kms_crypto_key" "pq_signer" {
  name     = "pq-signer"
  key_ring = "projects/x/locations/global/keyRings/r"
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_87"
  }
}

resource "aws_s3_bucket" "logs" {
  bucket = "rsa-aes-logs"
}
