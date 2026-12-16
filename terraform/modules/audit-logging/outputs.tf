output "bucket_arn" {
  value = aws_s3_bucket.trail.arn
}

output "trail_arn" {
  value = aws_cloudtrail.main.arn
}
