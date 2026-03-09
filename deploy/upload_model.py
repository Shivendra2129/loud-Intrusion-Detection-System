"""
Upload Model + Dashboard to S3.

Usage:
    python upload_model.py --bucket cloud-ids-bucket-123456789
"""
import argparse
import os
import glob
import mimetypes

import boto3


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--bucket', required=True, help='S3 bucket name')
    args = parser.parse_args()

    s3 = boto3.client('s3')
    base_dir = os.path.dirname(os.path.dirname(__file__))

    # ── Upload model files ────────────────────────────────────
    print("📤 Uploading model files...")
    model_dir = os.path.join(base_dir, 'ml', 'model')

    if not os.path.exists(model_dir):
        print("❌ Model directory not found! Run 'python ml/train_model.py' first.")
        return

    for filename in os.listdir(model_dir):
        filepath = os.path.join(model_dir, filename)
        s3_key = f'model/{filename}'
        s3.upload_file(filepath, args.bucket, s3_key)
        size_kb = os.path.getsize(filepath) / 1024
        print(f"   ✓ {s3_key} ({size_kb:.0f} KB)")

    # ── Upload dashboard files ────────────────────────────────
    print("\n📤 Uploading dashboard files...")
    dashboard_dir = os.path.join(base_dir, 'dashboard')

    for filename in ['index.html', 'style.css', 'script.js']:
        filepath = os.path.join(dashboard_dir, filename)
        if os.path.exists(filepath):
            content_type, _ = mimetypes.guess_type(filepath)
            s3.upload_file(
                filepath, args.bucket, f'dashboard/{filename}',
                ExtraArgs={'ContentType': content_type or 'text/html'},
            )
            print(f"   ✓ dashboard/{filename}")

    print("\n✅ Upload complete!")
    print(f"   Dashboard: http://{args.bucket}.s3-website-us-east-1.amazonaws.com/dashboard/index.html")


if __name__ == '__main__':
    main()
