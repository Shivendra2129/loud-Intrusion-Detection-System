"""
API Lambda — serves the dashboard REST API.

Endpoints:
  GET  /alerts              → list all alerts
  GET  /alerts/{id}         → get single alert
  POST /alerts/{id}/ack     → acknowledge an alert
  GET  /metrics             → summary metrics
"""
import json
import os
from datetime import datetime, timezone
from decimal import Decimal

import boto3
from boto3.dynamodb.conditions import Key, Attr

dynamodb = boto3.resource('dynamodb')
ALERTS_TABLE = os.environ.get('ALERTS_TABLE', 'cloud-ids-alerts')
table = dynamodb.Table(ALERTS_TABLE)


class DecimalEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, Decimal):
            return float(obj)
        return super().default(obj)


def lambda_handler(event, context):
    """API Gateway proxy handler."""
    path = event.get('path', '/')
    method = event.get('httpMethod', 'GET')
    path_params = event.get('pathParameters') or {}

    try:
        if path == '/alerts' and method == 'GET':
            result = get_alerts()
        elif path == '/metrics' and method == 'GET':
            result = get_metrics()
        elif '/ack' in path and method == 'POST':
            alert_id = path_params.get('id', path.split('/')[2])
            result = acknowledge_alert(alert_id)
        elif path.startswith('/alerts/') and method == 'GET':
            alert_id = path_params.get('id', path.split('/')[2])
            result = get_alert(alert_id)
        else:
            return resp(404, {'error': 'Not found'})

        return resp(200, result)
    except Exception as e:
        return resp(500, {'error': str(e)})


def get_alerts():
    """List all alerts, most recent first."""
    result = table.scan(Limit=100)
    items = result.get('Items', [])
    items.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
    return {'alerts': items, 'count': len(items)}


def get_alert(alert_id):
    """Get single alert."""
    result = table.scan(FilterExpression=Attr('alert_id').eq(alert_id), Limit=1)
    items = result.get('Items', [])
    if not items:
        return {'error': 'Not found'}
    return {'alert': items[0]}


def acknowledge_alert(alert_id):
    """Mark alert as acknowledged."""
    result = table.scan(FilterExpression=Attr('alert_id').eq(alert_id), Limit=1)
    items = result.get('Items', [])
    if not items:
        return {'error': 'Not found'}

    alert = items[0]
    table.update_item(
        Key={'alert_id': alert['alert_id'], 'timestamp': alert['timestamp']},
        UpdateExpression='SET #s = :status',
        ExpressionAttributeNames={'#s': 'status'},
        ExpressionAttributeValues={':status': 'ACKNOWLEDGED'},
    )
    return {'message': 'Alert acknowledged', 'alert_id': alert_id}


def get_metrics():
    """Get summary counts."""
    result = table.scan()
    items = result.get('Items', [])

    total = len(items)
    open_count = sum(1 for i in items if i.get('status') == 'OPEN')
    acked = sum(1 for i in items if i.get('status') == 'ACKNOWLEDGED')

    severity = {}
    for item in items:
        sev = item.get('severity', 'MEDIUM')
        severity[sev] = severity.get(sev, 0) + 1

    return {
        'total_alerts': total,
        'open_alerts': open_count,
        'acknowledged': acked,
        'severity_breakdown': severity,
    }


def resp(code, body):
    return {
        'statusCode': code,
        'headers': {
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Headers': 'Content-Type',
            'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
        },
        'body': json.dumps(body, cls=DecimalEncoder),
    }
