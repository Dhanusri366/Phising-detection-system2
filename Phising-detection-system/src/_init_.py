"""
Phishing Domain Detection System

A comprehensive AI/ML based platform for monitoring and detecting phishing domains/URLs 
targeting Critical Sector Entities (CSEs).

This package provides:
- Data collection and crawling capabilities
- Feature extraction from URLs, content, and network data
- Machine learning models for phishing detection
- Continuous domain monitoring and alerting
- Web dashboard for operators

Author: Phishing Detection Team
Version: 1.0.0
"""

__version__ = '1.0.0'
__author__ = 'Phishing Detection Team'
__email__ = 'support@phishing-detection-system.com'
__license__ = 'Proprietary'

# Import main classes for easy access
from .data_collection import DomainCrawler, WHOISClient, SSLChecker
from .feature_extraction import URLFeatureExtractor, ContentFeatureExtractor, NetworkFeatureExtractor
from .ml_model import ModelTrainer, Predictor
from .monitoring import DomainMonitor, AlertSystem
from .dashboard import create_app
from .utils import setup_logging, save_to_json, load_from_json, generate_report

# Define public API
__all__ = [
    # Data collection
    'DomainCrawler',
    'WHOISClient', 
    'SSLChecker',
    
    # Feature extraction
    'URLFeatureExtractor',
    'ContentFeatureExtractor',
    'NetworkFeatureExtractor',
    
    # Machine learning
    'ModelTrainer',
    'Predictor',
    
    # Monitoring and alerts
    'DomainMonitor',
    'AlertSystem',
    
    # Dashboard
    'create_app',
    
    # Utilities
    'setup_logging',
    'save_to_json',
    'load_from_json',
    'generate_report'
]

# Package metadata
PACKAGE_INFO = {
    'name': 'phishing-detection-system',
    'version': __version__,
    'description': 'AI-based Monitoring and Detection of Phishing Domains/URLs related to CSEs',
    'author': __author__,
    'email': __email__,
    'license': __license__,
    'compliance': {
        'no_third_party_apis': True,
        'on_premises_ready': True,
        'idn_support': True,
        'monitoring_capability': True,
        'real_time_detection': True
    }
}

def get_package_info():
    """Return package information"""
    return PACKAGE_INFO.copy()

def check_dependencies():
    """Check if all required dependencies are available"""
    import importlib
    import sys
    
    required_packages = [
        'requests',
        'tldextract',
        'python_whois',
        'beautifulsoup4',
        'scikit_learn',
        'pandas',
        'numpy',
        'flask',
        'schedule',
        'idna'
    ]
    
    missing_packages = []
    for package in required_packages:
        try:
            importlib.import_module(package.replace('_', '-'))
        except ImportError:
            missing_packages.append(package)
    
    return missing_packages

def initialize_system():
    """
    Initialize the phishing detection system
    
    Returns:
        bool: True if initialization successful, False otherwise
    """
    try:
        from .utils.logger import setup_logging
        from config import create_directories
        
        # Setup logging
        setup_logging()
        
        # Create necessary directories
        create_directories()
        
        # Check dependencies
        missing_deps = check_dependencies()
        if missing_deps:
            print(f"Warning: Missing dependencies: {missing_deps}")
            print("Please install required packages using: pip install -r requirements.txt")
        
        print("Phishing Detection System initialized successfully")
        return True
        
    except Exception as e:
        print(f"Failed to initialize system: {str(e)}")
        return False

# Initialize system when package is imported
if __name__ != "__main__":
    initialize_system()