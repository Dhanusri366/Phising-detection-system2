import joblib
import numpy as np
import pandas as pd
import logging
from datetime import datetime

from config import MODEL_PATH, FEATURE_SET, ALERT_THRESHOLD
from src.feature_extraction.url_features import URLFeatureExtractor
from src.feature_extraction.content_features import ContentFeatureExtractor
from src.feature_extraction.network_features import NetworkFeatureExtractor
from src.data_collection.crawler import DomainCrawler
from src.data_collection.whois_client import WHOISClient
from src.data_collection.ssl_checker import SSLChecker

class Predictor:
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.model_artifacts = None
        self.model = None
        self.scaler = None
        self.feature_selector = None
        self.selected_features = None
        
        # Initialize feature extractors
        self.url_extractor = URLFeatureExtractor()
        self.content_extractor = ContentFeatureExtractor()
        self.network_extractor = NetworkFeatureExtractor()
        
        # Initialize data collectors
        self.crawler = DomainCrawler()
        self.whois_client = WHOISClient()
        self.ssl_checker = SSLChecker()
        
        self.load_model()
    
    def load_model(self):
        """Load the trained model and artifacts"""
        try:
            if not MODEL_PATH.exists():
                self.logger.warning(f"Model file not found at {MODEL_PATH}")
                return False
            
            self.model_artifacts = joblib.load(MODEL_PATH)
            self.model = self.model_artifacts['model']
            self.scaler = self.model_artifacts['scaler']
            self.feature_selector = self.model_artifacts['feature_selector']
            self.selected_features = self.model_artifacts['selected_features']
            
            self.logger.info("Model loaded successfully")
            self.logger.info(f"Using {len(self.selected_features)} features")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to load model: {str(e)}")
            return False
    
    def extract_all_features(self, url):
        """Extract all features for a given URL"""
        features = {}
        
        try:
            # Extract URL features
            url_features = self.url_extractor.extract_features(url)
            features.update(url_features)
            
            # Crawl domain and extract content features
            crawl_result = self.crawler.crawl_domain(url)
            if crawl_result.get('success'):
                content_features = self.content_extractor.extract_features(
                    crawl_result.get('content', ''), 
                    url
                )
                features.update(content_features)
            
            # Get WHOIS information
            whois_info = self.whois_client.get_whois_info(url)
            
            # Get SSL information
            ssl_info = self.ssl_checker.get_ssl_info(url)
            
            # Get DNS information
            dns_info = self.crawler.get_dns_info(url)
            
            # Extract network features
            network_features = self.network_extractor.extract_features(
                url, whois_info, ssl_info, dns_info
            )
            features.update(network_features)
            
            # Add metadata
            features['analysis_timestamp'] = datetime.now().isoformat()
            features['url'] = url
            
        except Exception as e:
            self.logger.error(f"Error extracting features for {url}: {str(e)}")
        
        return features
    
    def prepare_features(self, features):
        """Prepare features for prediction"""
        try:
            # Create feature vector in the correct order
            feature_vector = []
            for feature_name in self.selected_features:
                feature_vector.append(features.get(feature_name, 0))
            
            # Convert to numpy array
            feature_array = np.array(feature_vector).reshape(1, -1)
            
            # Scale features
            feature_array_scaled = self.scaler.transform(feature_array)
            
            # Apply feature selection
            if self.feature_selector:
                feature_array_selected = self.feature_selector.transform(feature_array_scaled)
            else:
                feature_array_selected = feature_array_scaled
            
            return feature_array_selected
            
        except Exception as e:
            self.logger.error(f"Error preparing features: {str(e)}")
            return None
    
    def predict(self, url):
        """Predict if a URL is phishing"""
        if self.model is None:
            raise ValueError("Model not loaded. Please train or load a model first.")
        
        try:
            # Extract features
            features = self.extract_all_features(url)
            
            # Prepare features for prediction
            feature_vector = self.prepare_features(features)
            
            if feature_vector is None:
                raise ValueError("Failed to prepare features for prediction")
            
            # Make prediction
            prediction = self.model.predict(feature_vector)[0]
            probability = self.model.predict_proba(feature_vector)[0][1]
            
            # Determine confidence level
            confidence = self.get_confidence_level(probability)
            
            # Generate risk assessment
            risk_assessment = self.assess_risk(features, probability)
            
            return prediction, probability, features, confidence, risk_assessment
            
        except Exception as e:
            self.logger.error(f"Prediction failed for {url}: {str(e)}")
            raise
    
    def get_confidence_level(self, probability):
        """Get confidence level based on probability"""
        if probability >= 0.8:
            return 'high'
        elif probability >= 0.6:
            return 'medium'
        elif probability >= 0.4:
            return 'low'
        else:
            return 'very_low'
    
    def assess_risk(self, features, probability):
        """Assess risk based on features and probability"""
        risk_factors = []
        
        # Check URL-based risk factors
        if features.get('is_idn', 0):
            risk_factors.append('idn_domain')
        if features.get('has_phishing_keywords', 0):
            risk_factors.append('phishing_keywords')
        if features.get('is_suspicious_tld', 0):
            risk_factors.append('suspicious_tld')
        if features.get('is_obfuscated', 0):
            risk_factors.append('url_obfuscation')
        
        # Check content-based risk factors
        if features.get('has_login_form', 0) and features.get('has_password_field', 0):
            risk_factors.append('login_form_present')
        if features.get('has_redirect_meta', 0) or features.get('has_redirect_script', 0):
            risk_factors.append('page_redirect')
        
        # Check network-based risk factors
        if features.get('is_recently_registered', 0):
            risk_factors.append('recent_registration')
        if features.get('is_whois_protected', 0):
            risk_factors.append('whois_privacy')
        if not features.get('ssl_present', 0):
            risk_factors.append('no_ssl')
        elif features.get('has_ssl_issues', 0):
            risk_factors.append('ssl_issues')
        
        # Calculate risk score
        base_risk = probability
        risk_boost = len(risk_factors) * 0.1  # Each risk factor adds 10%
        total_risk = min(base_risk + risk_boost, 1.0)
        
        return {
            'risk_score': total_risk,
            'risk_level': 'high' if total_risk > 0.7 else 'medium' if total_risk > 0.4 else 'low',
            'risk_factors': risk_factors,
            'risk_factors_count': len(risk_factors)
        }
    
    def batch_predict(self, urls):
        """Predict multiple URLs"""
        results = []
        
        for url in urls:
            try:
                prediction, probability, features, confidence, risk_assessment = self.predict(url)
                
                result = {
                    'url': url,
                    'prediction': 'phishing' if prediction == 1 else 'legitimate',
                    'probability': probability,
                    'confidence': confidence,
                    'risk_assessment': risk_assessment,
                    'features': features,
                    'timestamp': datetime.now().isoformat(),
                    'success': True
                }
                
            except Exception as e:
                result = {
                    'url': url,
                    'prediction': 'error',
                    'error': str(e),
                    'timestamp': datetime.now().isoformat(),
                    'success': False
                }
            
            results.append(result)
        
        return results
    
    def get_model_info(self):
        """Get information about the loaded model"""
        if self.model_artifacts is None:
            return None
        
        return {
            'model_type': type(self.model).__name__,
            'training_date': self.model_artifacts.get('training_date'),
            'feature_count': len(self.selected_features),
            'selected_features': self.selected_features.tolist(),
            'best_params': self.model_artifacts.get('best_params', {}),
            'evaluation_metrics': self.model_artifacts.get('evaluation_results', {})
        }