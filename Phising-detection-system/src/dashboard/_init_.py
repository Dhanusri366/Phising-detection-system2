# Phishing Detection System Package
__version__ = '1.0.0'
__author__ = 'Phishing Detection Team'

from .data_collection import DomainCrawler, WHOISClient, SSLChecker
from .feature_extraction import URLFeatureExtractor, ContentFeatureExtractor, NetworkFeatureExtractor
from .ml_model import ModelTrainer, Predictor
from .monitoring import DomainMonitor, AlertSystem
from .dashboard import create_app
from .utils import setup_logging, generate_report

__all__ = [
    'DomainCrawler',
    'WHOISClient', 
    'SSLChecker',
    'URLFeatureExtractor',
    'ContentFeatureExtractor',
    'NetworkFeatureExtractor',
    'ModelTrainer',
    'Predictor',
    'DomainMonitor',
    'AlertSystem',
    'create_app',
    'setup_logging',
    'generate_report'
]