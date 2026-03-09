"""
Test Script — sends simulated network traffic to the Cloud IDS API
to verify end-to-end detection.

Usage:
    python test_ids.py --api-url https://xxxxx.execute-api.us-east-1.amazonaws.com/prod
"""
import argparse
import json
import requests
import time

# Test cases: (name, payload, expected_prediction)
TEST_CASES = [
    (
        "Normal HTTP Traffic",
        {
            "features": {
                "duration": 0, "src_bytes": 215, "dst_bytes": 45076,
                "land": 0, "wrong_fragment": 0, "urgent": 0, "hot": 0,
                "num_failed_logins": 0, "logged_in": 1,
                "count": 1, "srv_count": 1,
                "serror_rate": 0, "srv_serror_rate": 0, "rerror_rate": 0,
                "same_srv_rate": 1, "diff_srv_rate": 0,
                "dst_host_count": 25, "dst_host_srv_count": 25,
                "dst_host_same_srv_rate": 1, "dst_host_diff_srv_rate": 0,
                "dst_host_serror_rate": 0, "dst_host_srv_serror_rate": 0,
                "src_ip": "10.0.1.5", "dst_ip": "10.0.2.20",
                "protocol_type": "tcp", "service": "http", "flag": "SF",
            }
        },
        "NORMAL",
    ),
    (
        "SYN Flood DoS Attack",
        {
            "features": {
                "duration": 0, "src_bytes": 0, "dst_bytes": 0,
                "land": 0, "wrong_fragment": 0, "urgent": 0, "hot": 0,
                "num_failed_logins": 0, "logged_in": 0,
                "count": 510, "srv_count": 510,
                "serror_rate": 1.0, "srv_serror_rate": 1.0, "rerror_rate": 0,
                "same_srv_rate": 1, "diff_srv_rate": 0,
                "dst_host_count": 255, "dst_host_srv_count": 255,
                "dst_host_same_srv_rate": 1, "dst_host_diff_srv_rate": 0,
                "dst_host_serror_rate": 1, "dst_host_srv_serror_rate": 1,
                "src_ip": "203.0.113.88", "dst_ip": "10.0.1.3",
                "protocol_type": "tcp", "service": "http", "flag": "S0",
            }
        },
        "ATTACK",
    ),
    (
        "Port Scan (Probe)",
        {
            "features": {
                "duration": 0, "src_bytes": 0, "dst_bytes": 0,
                "land": 0, "wrong_fragment": 0, "urgent": 0, "hot": 0,
                "num_failed_logins": 0, "logged_in": 0,
                "count": 511, "srv_count": 1,
                "serror_rate": 0.99, "srv_serror_rate": 0.99, "rerror_rate": 0,
                "same_srv_rate": 0.01, "diff_srv_rate": 0.06,
                "dst_host_count": 255, "dst_host_srv_count": 1,
                "dst_host_same_srv_rate": 0, "dst_host_diff_srv_rate": 0.06,
                "dst_host_serror_rate": 1, "dst_host_srv_serror_rate": 1,
                "src_ip": "198.51.100.23", "dst_ip": "10.0.1.45",
                "protocol_type": "tcp", "service": "private", "flag": "S0",
            }
        },
        "ATTACK",
    ),
    (
        "SSH Brute Force (R2L)",
        {
            "features": {
                "duration": 1, "src_bytes": 294, "dst_bytes": 0,
                "land": 0, "wrong_fragment": 0, "urgent": 0, "hot": 0,
                "num_failed_logins": 4, "logged_in": 0,
                "count": 6, "srv_count": 6,
                "serror_rate": 0, "srv_serror_rate": 0, "rerror_rate": 1,
                "same_srv_rate": 1, "diff_srv_rate": 0,
                "dst_host_count": 255, "dst_host_srv_count": 10,
                "dst_host_same_srv_rate": 0.04, "dst_host_diff_srv_rate": 0.06,
                "dst_host_serror_rate": 0, "dst_host_srv_serror_rate": 0,
                "src_ip": "192.0.2.100", "dst_ip": "10.0.1.8",
                "protocol_type": "tcp", "service": "ssh", "flag": "REJ",
            }
        },
        "ATTACK",
    ),
]


def main():
    parser = argparse.ArgumentParser(description='Test Cloud IDS detection')
    parser.add_argument('--api-url', required=True, help='API Gateway URL')
    args = parser.parse_args()

    api_url = args.api_url.rstrip('/')
    predict_url = f'{api_url}/predict'

    print("=" * 60)
    print("  Cloud IDS — End-to-End Test")
    print("=" * 60)
    print(f"  API: {predict_url}\n")

    passed = 0
    failed = 0

    for name, payload, expected in TEST_CASES:
        print(f"  📡 Testing: {name}")
        try:
            res = requests.post(predict_url, json=payload, timeout=30)
            data = res.json()

            prediction = data.get('prediction', '?')
            probability = data.get('probability', 0)
            severity = data.get('severity', '—')
            alert_id = data.get('alert_id', '—')

            match = prediction == expected
            icon = '✅' if match else '❌'

            print(f"     {icon} Prediction: {prediction} "
                  f"(expected: {expected}) "
                  f"— {probability*100:.1f}% confidence — severity: {severity}")

            if alert_id != '—':
                print(f"     📋 Alert ID: {alert_id}")

            if match:
                passed += 1
            else:
                failed += 1

        except Exception as e:
            print(f"     ❌ Error: {e}")
            failed += 1

        time.sleep(0.5)

    print(f"\n{'=' * 60}")
    print(f"  Results: {passed} passed, {failed} failed, {len(TEST_CASES)} total")
    print(f"{'=' * 60}")

    # Check alerts in API
    print(f"\n  📊 Checking alerts...")
    try:
        res = requests.get(f'{api_url}/metrics', timeout=10)
        metrics = res.json()
        print(f"     Total alerts:  {metrics.get('total_alerts', 0)}")
        print(f"     Open alerts:   {metrics.get('open_alerts', 0)}")
        print(f"     Severity:      {metrics.get('severity_breakdown', {})}")
    except Exception as e:
        print(f"     ⚠️  Could not fetch metrics: {e}")

    print(f"\n  🎓 Done! Open your dashboard to see the results.")


if __name__ == '__main__':
    main()
