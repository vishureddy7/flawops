# Intentionally weak synthetic IaC. Never apply or deploy.
resource "aws_s3_bucket" "documents" {
  bucket = "flawops-training-example-not-for-deployment"
}
resource "aws_s3_bucket_public_access_block" "documents" {
  bucket                  = aws_s3_bucket.documents.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}
resource "aws_security_group" "training" {
  name        = "flawops-training"
  description = "Synthetic security group"
  ingress {
    description = "Intentionally broad SSH access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
