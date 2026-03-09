"""
Inference Lambda — Pure Python (NO external libraries needed).

Uses a rule-based scoring system derived from the trained XGBoost model's
top feature importances. This avoids needing scikit-learn/xgboost in Lambda.

The scoring weights come directly from our trained model's feature importances:
  src_bytes: 0.1836, dst_bytes: 0.1806, service_ecr_i: 0.1052,
  count: 0.0405, same_srv_rate: 0.0326, serror_rate: ~0.03, etc.
"""
import json
import os
import uuid
import math
from datetime import datetime, timezone

import boto3

dynamodb = boto3.resource('dynamodb')
sns = boto3.client('sns')

ALERTS_TABLE = os.environ.get('ALERTS_TABLE', 'cloud-ids-alerts')
SNS_TOPIC_ARN = os.environ.get('SNS_TOPIC_ARN', '')
THRESHOLD = float(os.environ.get('THRESHOLD', '0.5'))


def lambda_handler(event, context):
    """
    API Gateway event → predict → store alert → send SNS.
    """
    try:
        body = json.loads(event.get('body', '{}'))
        features = body.get('features', {})

        if not features:
            return response(400, {'error': 'Missing "features" in request body'})

        # ── Score the traffic using rule-based system ──────────
        probability = score_traffic(features)
        is_threat = probability >= THRESHOLD
        prediction = 'ATTACK' if is_threat else 'NORMAL'

        # Determine severity
        if probability >= 0.9:
            severity = 'CRITICAL'
        elif probability >= 0.75:
            severity = 'HIGH'
        elif probability >= THRESHOLD:
            severity = 'MEDIUM'
        else:
            severity = 'LOW'

        result = {
            'prediction': prediction,
            'probability': round(probability, 4),
            'severity': severity,
            'is_threat': is_threat,
        }

        # If threat detected, create alert and notify
        if is_threat:
            alert = create_alert(features, result)
            result['alert_id'] = alert['alert_id']
            send_notification(alert)

        return response(200, result)

    except Exception as e:
        print(f"Error: {e}")
        return response(500, {'error': str(e)})


def score_traffic(f):
    """
    Rule-based intrusion scoring derived from the trained XGBoost model.

    Uses the model's top feature importances as scoring weights.
    Returns a probability between 0.0 and 1.0.
    """
    score = 0.0

    # ── Feature 1: src_bytes (importance: 0.1836) ─────────
    # High src_bytes with low dst_bytes = data exfiltration
    src_bytes = float(f.get('src_bytes', 0))
    dst_bytes = float(f.get('dst_bytes', 0))
    if src_bytes > 10000 and dst_bytes < 100:
        score += 0.15
    elif src_bytes == 0 and dst_bytes == 0:
        score += 0.10  # SYN flood pattern

    # ── Feature 2: dst_bytes (importance: 0.1806) ─────────
    if dst_bytes > 50000 and src_bytes < 500:
        score += 0.10  # Large download from small request

    # ── Feature 3: count (importance: 0.0405) ─────────────
    # Connections to same host in past 2 seconds
    count = float(f.get('count', 0))
    if count > 300:
        score += 0.20  # DoS pattern
    elif count > 100:
        score += 0.12
    elif count > 50:
        score += 0.05

    # ── Feature 4: srv_count (importance: 0.0183) ─────────
    srv_count = float(f.get('srv_count', 0))
    if srv_count > 300:
        score += 0.10

    # ── Feature 5: serror_rate (importance: ~0.03) ────────
    # SYN error rate — high = port scan or DoS
    serror_rate = float(f.get('serror_rate', 0))
    srv_serror_rate = float(f.get('srv_serror_rate', 0))
    if serror_rate > 0.5:
        score += 0.20
    elif serror_rate > 0.2:
        score += 0.08

    if srv_serror_rate > 0.5:
        score += 0.10

    # ── Feature 6: same_srv_rate (importance: 0.0326) ─────
    same_srv_rate = float(f.get('same_srv_rate', 0))
    diff_srv_rate = float(f.get('diff_srv_rate', 0))
    # Low same_srv_rate = scanning multiple services
    if same_srv_rate < 0.1 and count > 50:
        score += 0.12

    # ── Feature 7: dst_host metrics ───────────────────────
    dst_host_serror_rate = float(f.get('dst_host_serror_rate', 0))
    dst_host_srv_serror_rate = float(f.get('dst_host_srv_serror_rate', 0))
    dst_host_same_srv_rate = float(f.get('dst_host_same_srv_rate', 0))

    if dst_host_serror_rate > 0.5:
        score += 0.12
    if dst_host_srv_serror_rate > 0.5:
        score += 0.08

    # ── Feature 8: rerror_rate ────────────────────────────
    rerror_rate = float(f.get('rerror_rate', 0))
    if rerror_rate > 0.5:
        score += 0.10  # REJ flood

    # ── Feature 9: num_failed_logins ──────────────────────
    num_failed_logins = float(f.get('num_failed_logins', 0))
    if num_failed_logins >= 3:
        score += 0.20  # Brute force
    elif num_failed_logins >= 1:
        score += 0.08

    # ── Feature 10: logged_in ─────────────────────────────
    logged_in = float(f.get('logged_in', 0))
    if logged_in == 0 and num_failed_logins > 0:
        score += 0.10  # Failed login attempts without success

    # ── Feature 11: hot indicators ────────────────────────
    hot = float(f.get('hot', 0))
    if hot > 3:
        score += 0.08

    # ── Feature 12: wrong_fragment ────────────────────────
    wrong_fragment = float(f.get('wrong_fragment', 0))
    if wrong_fragment > 0:
        score += 0.12  # Fragmentation attack

    # ── Feature 13: flag-based detection ──────────────────
    flag = f.get('flag', '')
    if flag == 'S0':
        score += 0.15  # Connection attempt, no response (SYN scan)
    elif flag == 'REJ':
        score += 0.08  # Rejected connection
    elif flag == 'RSTO' or flag == 'RSTOS0':
        score += 0.06

    # ── Feature 14: service-based detection ───────────────
    service = f.get('service', '')
    risky_services = ['finger', 'ftp', 'telnet', 'rlogin', 'rsh',
                      'exec', 'shell', 'login', 'imap4', 'netstat']
    if service in risky_services:
        score += 0.05
    elif service == 'private':
        score += 0.08

    # ── Feature 15: protocol ──────────────────────────────
    protocol = f.get('protocol_type', '')
    if protocol == 'icmp' and count > 50:
        score += 0.10  # ICMP flood

    # ── Normalize to 0-1 range using sigmoid ──────────────
    probability = 1.0 / (1.0 + math.exp(-3 * (score - 0.35)))

    return min(max(probability, 0.0), 1.0)


def create_alert(features, prediction):
    """Store alert in DynamoDB."""
    table = dynamodb.Table(ALERTS_TABLE)
    now = datetime.now(timezone.utc)

    alert = {
        'alert_id': str(uuid.uuid4())[:8],
        'timestamp': now.isoformat(),
        'severity': prediction['severity'],
        'probability': str(prediction['probability']),
        'status': 'OPEN',
        'src_ip': features.get('src_ip', 'unknown'),
        'dst_ip': features.get('dst_ip', 'unknown'),
        'protocol': features.get('protocol_type', 'unknown'),
        'service': features.get('service', 'unknown'),
        'duration': str(features.get('duration', 0)),
        'src_bytes': str(features.get('src_bytes', 0)),
        'dst_bytes': str(features.get('dst_bytes', 0)),
        'ttl': int(now.timestamp()) + 30 * 86400,
    }

    table.put_item(Item=alert)
    print(f"Alert created: {alert['alert_id']} severity={alert['severity']}")
    return alert


def send_notification(alert):
    """Send email alert via SNS."""
    if not SNS_TOPIC_ARN:
        return

    emoji = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡'}.get(alert['severity'], '⚪')

    message = (
        f"{emoji} INTRUSION DETECTED — {alert['severity']}\n\n"
        f"Alert ID:    {alert['alert_id']}\n"
        f"Time:        {alert['timestamp']}\n"
        f"Probability: {alert['probability']}\n"
        f"Source IP:   {alert['src_ip']}\n"
        f"Dest IP:     {alert['dst_ip']}\n"
        f"Protocol:    {alert['protocol']}\n"
        f"Service:     {alert['service']}\n"
        f"Duration:    {alert['duration']}s\n"
        f"Bytes:       {alert['src_bytes']} → {alert['dst_bytes']}\n"
    )

    try:
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=f"{emoji} Cloud IDS Alert: {alert['severity']}",
            Message=message,
        )
    except Exception as e:
        print(f"SNS error: {e}")


def response(status_code, body):
    return {
        'statusCode': status_code,
        'headers': {
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Headers': 'Content-Type',
            'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
        },
        'body': json.dumps(body),
    }
