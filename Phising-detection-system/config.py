"""
Configuration file for Phishing Domain Detection System
"""

import os
from datetime import timedelta

# Base directory
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Data paths
DATA_DIR = os.path.join(BASE_DIR, 'data')
TRAINING_DATA_DIR = os.path.join(DATA_DIR, 'training')
MOCK_DATA_DIR = os.path.join(DATA_DIR, 'mock')
RESULTS_DIR = os.path.join(DATA_DIR, 'results')

# Model paths
MODEL_DIR = os.path.join(BASE_DIR, 'models')
MODEL_PATH = os.path.join(MODEL_DIR, 'phishing_model.pkl')

# Logging configuration
LOG_DIR = os.path.join(BASE_DIR, 'logs')
LOG_FILE = os.path.join(LOG_DIR, 'phishing_detection.log')
LOG_LEVEL = 'INFO'  # DEBUG, INFO, WARNING, ERROR

# Monitoring configuration
MONITORING_PERIOD_DAYS = 90  # Configurable monitoring period
CHECK_INTERVAL_HOURS = 24    # Check domains once per day
ALERT_THRESHOLD = 0.7        # Probability threshold for alerts

# Crawler configuration
CRAWLER_DELAY = 1           # Delay between requests (seconds)
CRAWLER_TIMEOUT = 10        # Request timeout (seconds)
CRAWLER_MAX_RETRIES = 3     # Maximum retry attempts

# Feature configuration
FEATURE_SET = [
    # URL-based features (from Annexure A)
    'url_length', 'num_dots', 'num_hyphens', 'num_slashes', 
    'num_underscores', 'num_question_marks', 'num_equal_signs',
    'num_dollar_signs', 'num_exclamation_marks', 'num_hashtags',
    'num_percent_signs', 'domain_length', 'num_hyphens_in_domain',
    'has_special_chars_in_domain', 'num_subdomains', 'avg_subdomain_length',
    'has_hyphen_in_subdomain', 'path_length', 'has_query', 'has_fragment',
    'has_anchor', 'entropy_url', 'entropy_domain', 'is_idn',
    
    # Content-based features
    'has_favicon', 'num_images', 'has_login_form', 'has_password_field',
    'external_links_ratio', 'internal_links_ratio', 'ssl_present',
    
    # Network-based features
    'domain_age_days', 'is_whois_protected', 'ssl_cert_valid', 
    'ssl_cert_days_left'
]

# CSE domains (Critical Sector Entities) - to be loaded from training data
CSE_DOMAINS = [
    # Example CSE domains - these should be replaced with actual CSE domains
    'sbi.co.in',
    'onlinesbi.com',
    'pnb.co.in',
    'bankofindia.co.in',
    'canarabank.com'
]

# Model configuration
MODEL_CONFIG = {
    'random_forest': {
        'n_estimators': 100,
        'max_depth': 20,
        'min_samples_split': 2,
        'min_samples_leaf': 1,
        'random_state': 42,
        'class_weight': 'balanced'
    },
    'gradient_boosting': {
        'n_estimators': 100,
        'learning_rate': 0.1,
        'max_depth': 3,
        'random_state': 42
    }
}

# Dashboard configuration
DASHBOARD_CONFIG = {
    'host': '0.0.0.0',
    'port': 5000,
    'debug': False,
    'secret_key': 'phishing-detection-secret-key-change-in-production'
}

# Evaluation metrics (for model selection)
EVALUATION_METRICS = ['accuracy', 'precision', 'recall', 'f1', 'roc_auc']

# Risk scoring
RISK_SCORE_WEIGHTS = {
    'url_features': 0.4,
    'content_features': 0.3,
    'network_features': 0.3
}

# Alert levels
ALERT_LEVELS = {
    'high': 0.8,    # Probability >= 0.8
    'medium': 0.6,  # Probability >= 0.6
    'low': 0.4      # Probability >= 0.4
}

# Data sources for monitoring
DATA_SOURCES = {
    'dns': True,
    'whois': True,
    'ssl': True,
    'content': True,
    'social_media': False  # Would require API integration
}

# Compliance with problem statement requirements
COMPLIANCE_NOTES = {
    'no_third_party_apis': True,
    'on_premises_ready': True,
    'idn_support': True,
    'monitoring_capability': True,
    'real_time_detection': True
}

def create_directories():
    """Create all necessary directories"""
    directories = [
        DATA_DIR,
        TRAINING_DATA_DIR,
        MOCK_DATA_DIR,
        RESULTS_DIR,
        MODEL_DIR,
        LOG_DIR,
        os.path.join(BASE_DIR, 'src/data_collection'),
        os.path.join(BASE_DIR, 'src/feature_extraction'),
        os.path.join(BASE_DIR, 'src/ml_model'),
        os.path.join(BASE_DIR, 'src/monitoring'),
        os.path.join(BASE_DIR, 'src/dashboard'),
        os.path.join(BASE_DIR, 'src/dashboard/templates'),
        os.path.join(BASE_DIR, 'src/utils'),
        os.path.join(BASE_DIR, 'tests')
    ]
    
    for directory in directories:
        os.makedirs(directory, exist_ok=True)
    
    print("All directories created successfully")

# Create directories when config is imported
create_directories()