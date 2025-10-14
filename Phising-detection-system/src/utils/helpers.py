import json
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import os
import logging
from typing import Dict, List, Any, Optional

from config import RESULTS_DIR

logger = logging.getLogger(__name__)

def save_to_json(data, filename, indent=2):
    """Save data to JSON file"""
    try:
        with open(filename, 'w') as f:
            json.dump(data, f, indent=indent, default=str)
        logger.debug(f"Data saved to {filename}")
        return True
    except Exception as e:
        logger.error(f"Failed to save data to {filename}: {str(e)}")
        return False

def load_from_json(filename, default=None):
    """Load data from JSON file"""
    try:
        with open(filename, 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        logger.warning(f"File not found: {filename}")
        return default if default is not None else {}
    except Exception as e:
        logger.error(f"Failed to load data from {filename}: {str(e)}")
        return default if default is not None else {}

def generate_report(domain_data, output_format='json', include_features=False):
    """Generate a comprehensive report for a domain"""
    
    report = {
        'domain': domain_data.get('domain', ''),
        'analysis_date': datetime.now().isoformat(),
        'prediction': domain_data.get('prediction', 'unknown'),
        'probability': domain_data.get('probability', 0),
        'confidence': domain_data.get('confidence', 'unknown'),
        'risk_assessment': domain_data.get('risk_assessment', {}),
        'summary': generate_summary(domain_data)
    }
    
    if include_features:
        report['features'] = domain_data.get('features', {})
    
    # Add WHOIS information if available
    if 'whois_info' in domain_data:
        report['whois_info'] = domain_data['whois_info']
    
    # Add SSL information if available
    if 'ssl_info' in domain_data:
        report['ssl_info'] = domain_data['ssl_info']
    
    # Add DNS information if available
    if 'dns_info' in domain_data:
        report['dns_info'] = domain_data['dns_info']
    
    if output_format == 'json':
        return json.dumps(report, indent=2, default=str)
    elif output_format == 'dataframe':
        return pd.DataFrame([report])
    else:
        return report

def generate_summary(domain_data):
    """Generate a human-readable summary of the analysis"""
    
    prediction = domain_data.get('prediction', 'unknown')
    probability = domain_data.get('probability', 0)
    confidence = domain_data.get('confidence', 'unknown')
    risk_assessment = domain_data.get('risk_assessment', {})
    
    summary_parts = []
    
    # Basic prediction
    if prediction == 'phishing':
        summary_parts.append(f"This domain is classified as PHISHING with {probability:.1%} probability.")
    else:
        summary_parts.append(f"This domain is classified as LEGITIMATE with {probability:.1%} probability.")
    
    # Confidence level
    summary_parts.append(f"Confidence level: {confidence.upper()}.")
    
    # Risk factors
    risk_factors = risk_assessment.get('risk_factors', [])
    if risk_factors:
        summary_parts.append(f"Risk factors detected: {', '.join(risk_factors)}.")
    else:
        summary_parts.append("No significant risk factors detected.")
    
    # Key indicators
    features = domain_data.get('features', {})
    key_indicators = []
    
    if features.get('is_idn'):
        key_indicators.append("Internationalized Domain Name (IDN)")
    if features.get('is_recently_registered'):
        key_indicators.append("Recently registered domain")
    if features.get('is_whois_protected'):
        key_indicators.append("WHOIS privacy protection")
    if not features.get('ssl_present'):
        key_indicators.append("No SSL certificate")
    if features.get('has_login_form') and features.get('has_password_field'):
        key_indicators.append("Login form with password field")
    
    if key_indicators:
        summary_parts.append(f"Key indicators: {', '.join(key_indicators)}.")
    
    return " ".join(summary_parts)

def save_analysis_results(results, filename=None):
    """Save analysis results to file"""
    if filename is None:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = os.path.join(RESULTS_DIR, f'analysis_results_{timestamp}.json')
    
    try:
        # Convert numpy types to Python types for JSON serialization
        def convert_types(obj):
            if isinstance(obj, (np.integer, np.floating)):
                return obj.item()
            elif isinstance(obj, np.ndarray):
                return obj.tolist()
            elif isinstance(obj, dict):
                return {k: convert_types(v) for k, v in obj.items()}
            elif isinstance(obj, list):
                return [convert_types(item) for item in obj]
            else:
                return obj
        
        results = convert_types(results)
        
        with open(filename, 'w') as f:
            json.dump(results, f, indent=2, default=str)
        
        logger.info(f"Analysis results saved to {filename}")
        return filename
        
    except Exception as e:
        logger.error(f"Failed to save analysis results: {str(e)}")
        return None

def load_analysis_results(filename):
    """Load analysis results from file"""
    try:
        with open(filename, 'r') as f:
            return json.load(f)
    except Exception as e:
        logger.error(f"Failed to load analysis results from {filename}: {str(e)}")
        return None

def calculate_metrics(predictions, actual_labels):
    """Calculate performance metrics for predictions"""
    from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score
    
    try:
        y_true = actual_labels
        y_pred = [1 if p == 'phishing' else 0 for p in predictions]
        
        metrics = {
            'accuracy': accuracy_score(y_true, y_pred),
            'precision': precision_score(y_true, y_pred, zero_division=0),
            'recall': recall_score(y_true, y_pred, zero_division=0),
            'f1_score': f1_score(y_true, y_pred, zero_division=0),
            'total_samples': len(y_true),
            'phishing_count': sum(y_pred),
            'legitimate_count': len(y_pred) - sum(y_pred)
        }
        
        return metrics
        
    except Exception as e:
        logger.error(f"Failed to calculate metrics: {str(e)}")
        return {}

def format_timedelta(delta):
    """Format timedelta to human-readable string"""
    days = delta.days
    hours, remainder = divmod(delta.seconds, 3600)
    minutes, seconds = divmod(remainder, 60)
    
    parts = []
    if days > 0:
        parts.append(f"{days}d")
    if hours > 0:
        parts.append(f"{hours}h")
    if minutes > 0:
        parts.append(f"{minutes}m")
    if seconds > 0 or not parts:
        parts.append(f"{seconds}s")
    
    return " ".join(parts)

def get_file_size(file_path):
    """Get human-readable file size"""
    try:
        size_bytes = os.path.getsize(file_path)
        
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.2f} {unit}"
            size_bytes /= 1024.0
        
        return f"{size_bytes:.2f} TB"
    except:
        return "Unknown"

def validate_domain(domain):
    """Basic domain validation"""
    import re
    
    # Basic domain pattern
    pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$'
    
    if not domain:
        return False
    
    # Remove protocol and path for validation
    clean_domain = domain.replace('http://', '').replace('https://', '').split('/')[0]
    
    return bool(re.match(pattern, clean_domain))

def chunk_list(lst, chunk_size):
    """Split list into chunks of specified size"""
    for i in range(0, len(lst), chunk_size):
        yield lst[i:i + chunk_size]

def retry_on_failure(max_retries=3, delay=1, exceptions=(Exception,)):
    """Decorator for retrying functions on failure"""
    def decorator(func):
        def wrapper(*args, **kwargs):
            for attempt in range(max_retries):
                try:
                    return func(*args, **kwargs)
                except exceptions as e:
                    if attempt == max_retries - 1:
                        raise e
                    logger.warning(f"Attempt {attempt + 1} failed: {str(e)}. Retrying in {delay} seconds...")
                    time.sleep(delay)
            return None
        return wrapper
    return decorator