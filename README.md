# 🛡️ Cloud Intrusion Detection System Using Machine Learning (AWS Free Tier)

A college project that uses **Machine Learning (XGBoost)** to detect network intrusions, deployed on **AWS Free Tier** services.

## Architecture

```
[NSL-KDD Dataset] → [Local Python Training] → [Trained Model .pkl]
                                                      ↓
                                              [Upload to S3]
                                                      ↓
[Test Traffic] → [API Gateway] → [Lambda Inference] → [Load model from S3]
                                       ↓                      ↓
                                [DynamoDB Alerts]    [SNS Email Alert]
                                       ↓
                           [S3 Static Website Dashboard]
```

## Tech Stack

| Component | Technology | Cost |
|---|---|---|
| ML Model | Python + XGBoost + scikit-learn | **Free** (local) |
| Storage | AWS S3 | **Free** (5 GB) |
| Inference | AWS Lambda | **Free** (1M req/mo) |
| Database | AWS DynamoDB | **Free** (25 GB) |
| API | AWS API Gateway | **Free** (1M calls/mo) |
| Alerts | AWS SNS | **Free** (1M emails) |
| Dashboard | HTML/CSS/JS on S3 | **Free** |

> **Total cost: $0/month** (within AWS Free Tier limits)

## Quick Start

### 1. Install Dependencies
```bash
cd ml
pip install -r requirements.txt
```

### 2. Train the Model
```bash
python train_model.py
```
This downloads the NSL-KDD dataset, trains XGBoost, and saves the model to `ml/model/`.

### 3. Setup AWS Resources
```bash
cd ../deploy
python setup_aws.py --email your-email@example.com
```
Creates: S3 bucket, DynamoDB table, SNS topic, Lambda functions, API Gateway.
**Check your email** and confirm the SNS subscription!

### 4. Upload Model + Dashboard
```bash
python upload_model.py --bucket cloud-ids-bucket-YOUR_ACCOUNT_ID
```

### 5. Test the System
```bash
cd ..
python test_ids.py --api-url https://xxxxx.execute-api.us-east-1.amazonaws.com/prod
```

### 6. Open Dashboard
Open the S3 website URL printed by the setup script. Set the API URL in the dashboard settings.

## Project Structure

```
├── ml/                        # ML training (runs locally)
│   ├── train_model.py         # Train XGBoost on NSL-KDD
│   ├── dataset_loader.py      # Download & preprocess dataset
│   └── requirements.txt
├── lambda/                    # AWS Lambda functions
│   ├── inference/lambda_function.py   # ML prediction
│   └── api/lambda_function.py         # Dashboard API
├── dashboard/                 # Static website
│   ├── index.html
│   ├── style.css
│   └── script.js
├── deploy/                    # AWS deployment scripts
│   ├── setup_aws.py           # Create all AWS resources
│   └── upload_model.py        # Upload model + dashboard
├── test_ids.py                # End-to-end testing
└── README.md
```

## ML Model Details

- **Dataset**: NSL-KDD (public, widely used for IDS research)
- **Algorithm**: XGBoost (Gradient Boosted Trees)
- **Classification**: Binary (Normal vs Attack)
- **Attack types detected**: DoS, Probe, R2L, U2R
- **Features**: 41 network traffic features (protocol, bytes, flags, error rates, etc.)

## How to Clean Up

```bash
# Delete all AWS resources to avoid any charges
aws s3 rb s3://cloud-ids-bucket-YOUR_ID --force
aws dynamodb delete-table --table-name cloud-ids-alerts
aws lambda delete-function --function-name cloud-ids-inference
aws lambda delete-function --function-name cloud-ids-api
```

## License
MIT — For educational purposes.
