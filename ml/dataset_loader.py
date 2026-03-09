"""
NSL-KDD Dataset Loader — Downloads and preprocesses the NSL-KDD dataset
for training the intrusion detection model.

NSL-KDD is a public, free dataset widely used for IDS research.
"""
import os
import urllib.request
import pandas as pd
import numpy as np

# NSL-KDD column names (41 features + 1 label + 1 difficulty)
COLUMN_NAMES = [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
    'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
    'num_compromised', 'root_shell', 'su_attempted', 'num_root',
    'num_file_creations', 'num_shells', 'num_access_files', 'num_outbound_cmds',
    'is_host_login', 'is_guest_login', 'count', 'srv_count', 'serror_rate',
    'srv_serror_rate', 'rerror_rate', 'srv_rerror_rate', 'same_srv_rate',
    'diff_srv_rate', 'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
    'dst_host_srv_diff_host_rate', 'dst_host_serror_rate', 'dst_host_srv_serror_rate',
    'dst_host_rerror_rate', 'dst_host_srv_rerror_rate',
    'label', 'difficulty_level',
]

# URLs for NSL-KDD dataset
TRAIN_URL = 'https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain+.txt'
TEST_URL = 'https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest+.txt'

# Attack categories
ATTACK_CATEGORIES = {
    'normal': 'Normal',
    # DoS attacks
    'back': 'DoS', 'land': 'DoS', 'neptune': 'DoS', 'pod': 'DoS',
    'smurf': 'DoS', 'teardrop': 'DoS', 'mailbomb': 'DoS', 'apache2': 'DoS',
    'processtable': 'DoS', 'udpstorm': 'DoS',
    # Probe attacks
    'ipsweep': 'Probe', 'nmap': 'Probe', 'portsweep': 'Probe', 'satan': 'Probe',
    'mscan': 'Probe', 'saint': 'Probe',
    # R2L attacks
    'ftp_write': 'R2L', 'guess_passwd': 'R2L', 'imap': 'R2L', 'multihop': 'R2L',
    'phf': 'R2L', 'spy': 'R2L', 'warezclient': 'R2L', 'warezmaster': 'R2L',
    'snmpgetattack': 'R2L', 'named': 'R2L', 'xlock': 'R2L', 'xsnoop': 'R2L',
    'sendmail': 'R2L', 'httptunnel': 'R2L', 'worm': 'R2L',
    # U2R attacks
    'buffer_overflow': 'U2R', 'loadmodule': 'U2R', 'perl': 'U2R', 'rootkit': 'U2R',
    'xterm': 'U2R', 'ps': 'U2R', 'sqlattack': 'U2R',
}

DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')


def download_dataset():
    """Download NSL-KDD dataset if not already present."""
    os.makedirs(DATA_DIR, exist_ok=True)

    train_path = os.path.join(DATA_DIR, 'KDDTrain+.txt')
    test_path = os.path.join(DATA_DIR, 'KDDTest+.txt')

    if not os.path.exists(train_path):
        print("📥 Downloading KDDTrain+.txt ...")
        urllib.request.urlretrieve(TRAIN_URL, train_path)
        print("   ✓ Downloaded")

    if not os.path.exists(test_path):
        print("📥 Downloading KDDTest+.txt ...")
        urllib.request.urlretrieve(TEST_URL, test_path)
        print("   ✓ Downloaded")

    return train_path, test_path


def load_and_preprocess():
    """Load NSL-KDD data and return preprocessed features and labels."""
    train_path, test_path = download_dataset()

    # Load CSVs
    train_df = pd.read_csv(train_path, names=COLUMN_NAMES, header=None)
    test_df = pd.read_csv(test_path, names=COLUMN_NAMES, header=None)

    print(f"📊 Training samples: {len(train_df)}")
    print(f"📊 Testing samples:  {len(test_df)}")

    # Map labels to binary (normal=0, attack=1)
    train_df['binary_label'] = train_df['label'].apply(
        lambda x: 0 if x == 'normal' else 1
    )
    test_df['binary_label'] = test_df['label'].apply(
        lambda x: 0 if x == 'normal' else 1
    )

    # Map to attack categories
    train_df['attack_category'] = train_df['label'].apply(
        lambda x: ATTACK_CATEGORIES.get(x, 'Unknown')
    )
    test_df['attack_category'] = test_df['label'].apply(
        lambda x: ATTACK_CATEGORIES.get(x, 'Unknown')
    )

    # Drop difficulty_level
    train_df.drop('difficulty_level', axis=1, inplace=True)
    test_df.drop('difficulty_level', axis=1, inplace=True)

    # Encode categorical columns
    categorical_cols = ['protocol_type', 'service', 'flag']

    # One-hot encode
    train_df = pd.get_dummies(train_df, columns=categorical_cols, drop_first=True)
    test_df = pd.get_dummies(test_df, columns=categorical_cols, drop_first=True)

    # Align columns (test may have different dummy columns)
    train_cols = set(train_df.columns)
    test_cols = set(test_df.columns)

    for col in train_cols - test_cols:
        test_df[col] = 0
    for col in test_cols - train_cols:
        train_df[col] = 0

    # Sort columns to ensure same order
    common_cols = sorted(list(train_cols | test_cols))
    train_df = train_df[common_cols]
    test_df = test_df[common_cols]

    # Separate features and labels
    non_feature_cols = ['label', 'binary_label', 'attack_category']
    feature_cols = [c for c in train_df.columns if c not in non_feature_cols]

    X_train = train_df[feature_cols].values.astype(np.float32)
    y_train = train_df['binary_label'].values
    X_test = test_df[feature_cols].values.astype(np.float32)
    y_test = test_df['binary_label'].values

    print(f"\n📋 Features: {len(feature_cols)}")
    print(f"🔵 Train — Normal: {(y_train == 0).sum()}, Attack: {(y_train == 1).sum()}")
    print(f"🔵 Test  — Normal: {(y_test == 0).sum()}, Attack: {(y_test == 1).sum()}")

    return X_train, X_test, y_train, y_test, feature_cols


if __name__ == '__main__':
    X_train, X_test, y_train, y_test, feature_cols = load_and_preprocess()
    print(f"\n✅ Dataset ready! Shape: train={X_train.shape}, test={X_test.shape}")
