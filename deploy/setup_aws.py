"""
AWS Setup Script — creates all required AWS resources using Boto3.

All resources are AWS Free Tier compatible.

Usage:
    python setup_aws.py --email your-email@example.com

Resources created:
    - S3 bucket for model + dashboard
    - DynamoDB table for alerts
    - SNS topic + email subscription
    - IAM role for Lambda
    - Lambda functions (inference + API)
    - API Gateway REST API
"""
import argparse
import json
import os
import time
import zipfile
import io

import boto3

REGION = 'us-east-1'
PROJECT = 'cloud-ids'


def main():
    parser = argparse.ArgumentParser(description='Setup AWS resources for Cloud IDS')
    parser.add_argument('--email', required=True, help='Email for SNS alert notifications')
    parser.add_argument('--region', default=REGION, help='AWS region (default: us-east-1)')
    args = parser.parse_args()

    print("=" * 60)
    print("  Cloud IDS — AWS Setup (Free Tier)")
    print("=" * 60)

    session = boto3.Session(region_name=args.region)
    account_id = session.client('sts').get_caller_identity()['Account']
    bucket_name = f'{PROJECT}-bucket-{account_id}'

    # ── 1. S3 Bucket ──────────────────────────────────────────
    print("\n📦 Creating S3 bucket...")
    s3 = session.client('s3')
    try:
        if args.region == 'us-east-1':
            s3.create_bucket(Bucket=bucket_name)
        else:
            s3.create_bucket(
                Bucket=bucket_name,
                CreateBucketConfiguration={'LocationConstraint': args.region},
            )
        print(f"   ✓ Bucket: {bucket_name}")
    except s3.exceptions.BucketAlreadyOwnedByYou:
        print(f"   ✓ Bucket already exists: {bucket_name}")

    # Enable static website hosting
    s3.put_bucket_website(
        Bucket=bucket_name,
        WebsiteConfiguration={
            'IndexDocument': {'Suffix': 'index.html'},
            'ErrorDocument': {'Key': 'index.html'},
        },
    )

    # Set bucket policy for public read on dashboard/
    bucket_policy = {
        'Version': '2012-10-17',
        'Statement': [{
            'Effect': 'Allow',
            'Principal': '*',
            'Action': 's3:GetObject',
            'Resource': f'arn:aws:s3:::{bucket_name}/dashboard/*',
        }],
    }
    s3.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(bucket_policy))
    print(f"   ✓ Static website enabled")

    # ── 2. DynamoDB Table ─────────────────────────────────────
    print("\n🗄️  Creating DynamoDB table...")
    dynamodb = session.client('dynamodb')
    try:
        dynamodb.create_table(
            TableName=f'{PROJECT}-alerts',
            KeySchema=[
                {'AttributeName': 'alert_id', 'KeyType': 'HASH'},
                {'AttributeName': 'timestamp', 'KeyType': 'RANGE'},
            ],
            AttributeDefinitions=[
                {'AttributeName': 'alert_id', 'AttributeType': 'S'},
                {'AttributeName': 'timestamp', 'AttributeType': 'S'},
            ],
            BillingMode='PAY_PER_REQUEST',  # Free tier: 25 RCU/WCU
        )
        print(f"   ✓ Table: {PROJECT}-alerts")
        # Wait for table to be active
        print("   ⏳ Waiting for table to become active...")
        waiter = dynamodb.get_waiter('table_exists')
        waiter.wait(TableName=f'{PROJECT}-alerts')
        print("   ✓ Table active")
    except dynamodb.exceptions.ResourceInUseException:
        print(f"   ✓ Table already exists: {PROJECT}-alerts")

    # ── 3. SNS Topic ──────────────────────────────────────────
    print("\n📧 Creating SNS topic...")
    sns = session.client('sns')
    topic = sns.create_topic(Name=f'{PROJECT}-alerts')
    topic_arn = topic['TopicArn']
    print(f"   ✓ Topic: {topic_arn}")

    sns.subscribe(
        TopicArn=topic_arn,
        Protocol='email',
        Endpoint=args.email,
    )
    print(f"   ✓ Subscription: {args.email}")
    print(f"   ⚠️  CHECK YOUR EMAIL and confirm the subscription!")

    # ── 4. IAM Role for Lambda ────────────────────────────────
    print("\n🔐 Creating IAM role...")
    iam = session.client('iam')
    role_name = f'{PROJECT}-lambda-role'

    trust_policy = {
        'Version': '2012-10-17',
        'Statement': [{
            'Effect': 'Allow',
            'Principal': {'Service': 'lambda.amazonaws.com'},
            'Action': 'sts:AssumeRole',
        }],
    }

    try:
        role = iam.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=json.dumps(trust_policy),
            Description='Cloud IDS Lambda execution role',
        )
        role_arn = role['Role']['Arn']
        print(f"   ✓ Role: {role_name}")

        # Attach policies
        iam.attach_role_policy(
            RoleName=role_name,
            PolicyArn='arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole',
        )

        # Custom policy for S3 + DynamoDB + SNS
        custom_policy = {
            'Version': '2012-10-17',
            'Statement': [
                {
                    'Effect': 'Allow',
                    'Action': ['s3:GetObject'],
                    'Resource': f'arn:aws:s3:::{bucket_name}/*',
                },
                {
                    'Effect': 'Allow',
                    'Action': ['dynamodb:PutItem', 'dynamodb:GetItem', 'dynamodb:Scan', 'dynamodb:UpdateItem'],
                    'Resource': f'arn:aws:dynamodb:{args.region}:{account_id}:table/{PROJECT}-alerts',
                },
                {
                    'Effect': 'Allow',
                    'Action': ['sns:Publish'],
                    'Resource': topic_arn,
                },
            ],
        }

        iam.put_role_policy(
            RoleName=role_name,
            PolicyName=f'{PROJECT}-policy',
            PolicyDocument=json.dumps(custom_policy),
        )
        print(f"   ✓ Policies attached")

        # Wait for role to propagate
        print("   ⏳ Waiting for role to propagate...")
        time.sleep(10)

    except iam.exceptions.EntityAlreadyExistsException:
        role = iam.get_role(RoleName=role_name)
        role_arn = role['Role']['Arn']
        print(f"   ✓ Role already exists: {role_name}")

    # ── 5. Lambda Functions ───────────────────────────────────
    print("\n⚡ Creating Lambda functions...")
    lambda_client = session.client('lambda')

    env_vars = {
        'MODEL_BUCKET': bucket_name,
        'ALERTS_TABLE': f'{PROJECT}-alerts',
        'SNS_TOPIC_ARN': topic_arn,
        'THRESHOLD': '0.5',
    }

    # Create inference Lambda
    inference_zip = create_lambda_zip('../lambda/inference/lambda_function.py')
    create_or_update_lambda(
        lambda_client, f'{PROJECT}-inference', role_arn,
        inference_zip, env_vars, 'Inference function',
    )

    # Create API Lambda
    api_zip = create_lambda_zip('../lambda/api/lambda_function.py')
    create_or_update_lambda(
        lambda_client, f'{PROJECT}-api', role_arn,
        api_zip, {'ALERTS_TABLE': f'{PROJECT}-alerts'}, 'API function',
    )

    # ── 6. API Gateway ────────────────────────────────────────
    print("\n🌐 Creating API Gateway...")
    apigw = session.client('apigateway')

    # Check if API already exists
    apis = apigw.get_rest_apis()
    api_id = None
    for api in apis['items']:
        if api['name'] == f'{PROJECT}-api':
            api_id = api['id']
            break

    if not api_id:
        api = apigw.create_rest_api(
            name=f'{PROJECT}-api',
            description='Cloud IDS API',
            endpointConfiguration={'types': ['REGIONAL']},
        )
        api_id = api['id']

    print(f"   ✓ API: {api_id}")

    # Get root resource
    resources = apigw.get_resources(restApiId=api_id)
    root_id = [r for r in resources['items'] if r['path'] == '/'][0]['id']

    # Create resources and methods
    setup_api_resource(apigw, lambda_client, api_id, root_id,
                       'predict', f'{PROJECT}-inference', args.region, account_id)
    setup_api_resource(apigw, lambda_client, api_id, root_id,
                       'alerts', f'{PROJECT}-api', args.region, account_id)
    setup_api_resource(apigw, lambda_client, api_id, root_id,
                       'metrics', f'{PROJECT}-api', args.region, account_id)

    # Deploy API
    apigw.create_deployment(restApiId=api_id, stageName='prod')
    api_url = f'https://{api_id}.execute-api.{args.region}.amazonaws.com/prod'
    print(f"   ✓ API URL: {api_url}")

    # ── 7. Summary ────────────────────────────────────────────
    dashboard_url = f'http://{bucket_name}.s3-website-{args.region}.amazonaws.com/dashboard/index.html'

    print("\n" + "=" * 60)
    print("  ✅ SETUP COMPLETE!")
    print("=" * 60)
    print(f"\n  S3 Bucket:     {bucket_name}")
    print(f"  DynamoDB:      {PROJECT}-alerts")
    print(f"  SNS Topic:     {topic_arn}")
    print(f"  API URL:       {api_url}")
    print(f"  Dashboard:     {dashboard_url}")
    print(f"\n  Next steps:")
    print(f"    1. Confirm SNS email subscription")
    print(f"    2. Run: python upload_model.py --bucket {bucket_name}")
    print(f"    3. Run: python ../test_ids.py --api-url {api_url}")
    print(f"    4. Open dashboard: {dashboard_url}")

    # Save config
    config = {
        'bucket_name': bucket_name,
        'table_name': f'{PROJECT}-alerts',
        'sns_topic_arn': topic_arn,
        'api_url': api_url,
        'dashboard_url': dashboard_url,
        'region': args.region,
    }
    config_path = os.path.join(os.path.dirname(__file__), 'aws_config.json')
    with open(config_path, 'w') as f:
        json.dump(config, f, indent=2)
    print(f"\n  Config saved: {config_path}")


def create_lambda_zip(source_file):
    """Create a zip file containing the Lambda function code."""
    source_path = os.path.join(os.path.dirname(__file__), source_file)
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
        zf.write(source_path, 'lambda_function.py')
    return zip_buffer.getvalue()


def create_or_update_lambda(client, name, role_arn, code_zip, env_vars, desc):
    """Create or update a Lambda function."""
    try:
        client.create_function(
            FunctionName=name,
            Runtime='python3.12',
            Role=role_arn,
            Handler='lambda_function.lambda_handler',
            Code={'ZipFile': code_zip},
            Description=desc,
            Timeout=30,
            MemorySize=256,
            Environment={'Variables': env_vars},
        )
        print(f"   ✓ Lambda: {name} (created)")
    except client.exceptions.ResourceConflictException:
        client.update_function_code(
            FunctionName=name,
            ZipFile=code_zip,
        )
        client.update_function_configuration(
            FunctionName=name,
            Environment={'Variables': env_vars},
        )
        print(f"   ✓ Lambda: {name} (updated)")


def setup_api_resource(apigw, lambda_client, api_id, root_id, path, lambda_name, region, account_id):
    """Create API Gateway resource with Lambda integration."""
    # Check if resource exists
    resources = apigw.get_resources(restApiId=api_id)
    resource_id = None
    for r in resources['items']:
        if r.get('pathPart') == path:
            resource_id = r['id']
            break

    if not resource_id:
        resource = apigw.create_resource(
            restApiId=api_id,
            parentId=root_id,
            pathPart=path,
        )
        resource_id = resource['id']

    # Add methods
    for method in ['GET', 'POST']:
        try:
            apigw.put_method(
                restApiId=api_id,
                resourceId=resource_id,
                httpMethod=method,
                authorizationType='NONE',
            )
        except apigw.exceptions.ConflictException:
            pass

        lambda_arn = f'arn:aws:lambda:{region}:{account_id}:function:{lambda_name}'

        apigw.put_integration(
            restApiId=api_id,
            resourceId=resource_id,
            httpMethod=method,
            type='AWS_PROXY',
            integrationHttpMethod='POST',
            uri=f'arn:aws:apigateway:{region}:lambda:path/2015-03-31/functions/{lambda_arn}/invocations',
        )

        # Grant API Gateway permission to invoke Lambda
        try:
            lambda_client.add_permission(
                FunctionName=lambda_name,
                StatementId=f'{path}-{method}-{int(time.time())}',
                Action='lambda:InvokeFunction',
                Principal='apigateway.amazonaws.com',
            )
        except lambda_client.exceptions.ResourceConflictException:
            pass

    # Add CORS OPTIONS method
    try:
        apigw.put_method(
            restApiId=api_id,
            resourceId=resource_id,
            httpMethod='OPTIONS',
            authorizationType='NONE',
        )
        apigw.put_integration(
            restApiId=api_id,
            resourceId=resource_id,
            httpMethod='OPTIONS',
            type='MOCK',
            requestTemplates={'application/json': '{"statusCode": 200}'},
        )
        apigw.put_method_response(
            restApiId=api_id,
            resourceId=resource_id,
            httpMethod='OPTIONS',
            statusCode='200',
            responseParameters={
                'method.response.header.Access-Control-Allow-Headers': False,
                'method.response.header.Access-Control-Allow-Methods': False,
                'method.response.header.Access-Control-Allow-Origin': False,
            },
        )
        apigw.put_integration_response(
            restApiId=api_id,
            resourceId=resource_id,
            httpMethod='OPTIONS',
            statusCode='200',
            responseParameters={
                'method.response.header.Access-Control-Allow-Headers': "'Content-Type'",
                'method.response.header.Access-Control-Allow-Methods': "'GET,POST,OPTIONS'",
                'method.response.header.Access-Control-Allow-Origin': "'*'",
            },
        )
    except apigw.exceptions.ConflictException:
        pass


if __name__ == '__main__':
    main()
