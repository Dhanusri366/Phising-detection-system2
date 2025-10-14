"""
Unit tests for machine learning models
"""

import unittest
import pandas as pd
import numpy as np
from unittest.mock import Mock, patch, MagicMock
import sys
import os
import tempfile
import shutil

# Add src to path
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from src.ml_model.trainer import ModelTrainer
from src.ml_model.predictor import Predictor
from src.feature_extraction.url_features import URLFeatureExtractor


class TestModelTrainer(unittest.TestCase):
    """Test model training functionality"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.trainer = ModelTrainer()
        self.temp_dir = tempfile.mkdtemp()
        
        # Create sample training data
        self.sample_data = self._create_sample_data()
        
    def tearDown(self):
        """Clean up test fixtures"""
        shutil.rmtree(self.temp_dir)
    
    def _create_sample_data(self):
        """Create sample training data for testing"""
        # Create realistic feature data
        np.random.seed(42)
        
        n_samples = 100
        features = [
            'url_length', 'num_dots', 'num_hyphens', 'num_slashes', 
            'num_underscores', 'domain_length', 'num_subdomains',
            'has_login_form', 'has_password_field', 'ssl_present',
            'domain_age_days', 'is_whois_protected'
        ]
        
        data = {}
        for feature in features:
            if feature in ['has_login_form', 'has_password_field', 'ssl_present', 'is_whois_protected']:
                # Binary features
                data[feature] = np.random.randint(0, 2, n_samples)
            elif feature == 'domain_age_days':
                # Domain age (some negative for recently registered)
                data[feature] = np.random.randint(-1, 365*3, n_samples)
            else:
                # Numerical features
                data[feature] = np.random.randint(0, 50, n_samples)
        
        # Create labels (60% legitimate, 40% phishing)
        labels = np.random.choice([0, 1], n_samples, p=[0.6, 0.4])
        data['label'] = labels
        
        return pd.DataFrame(data)
    
    def test_load_training_data_csv(self):
        """Test loading training data from CSV"""
        # Save sample data to CSV
        csv_path = os.path.join(self.temp_dir, 'test_data.csv')
        self.sample_data.to_csv(csv_path, index=False)
        
        # Load data
        loaded_data = self.trainer.load_training_data(csv_path)
        
        self.assertIsInstance(loaded_data, pd.DataFrame)
        self.assertEqual(len(loaded_data), len(self.sample_data))
        self.assertIn('label', loaded_data.columns)
    
    def test_preprocess_data(self):
        """Test data preprocessing"""
        # Test with sample data
        X, y, selected_features = self.trainer.preprocess_data(self.sample_data)
        
        self.assertIsInstance(X, np.ndarray)
        self.assertIsInstance(y, np.ndarray)
        self.assertIsInstance(selected_features, np.ndarray)
        
        # Verify shapes
        self.assertEqual(X.shape[0], len(y))
        self.assertEqual(X.shape[1], len(selected_features))
        
        # Verify no NaN values
        self.assertFalse(np.isnan(X).any())
        self.assertFalse(np.isnan(y).any())
    
    @patch('src.ml_model.trainer.GridSearchCV')
    @patch('src.ml_model.trainer.cross_val_score')
    def test_train_model_with_cv(self, mock_cv, mock_grid_search):
        """Test model training with cross-validation (mocked)"""
        # Mock the cross-validation and grid search
        mock_cv.return_value = np.array([0.85, 0.82, 0.87, 0.84, 0.86])
        
        mock_best_estimator = Mock()
        mock_best_params = {'n_estimators': 100, 'max_depth': 20}
        
        mock_grid_search_instance = Mock()
        mock_grid_search_instance.best_estimator_ = mock_best_estimator
        mock_grid_search_instance.best_params_ = mock_best_params
        mock_grid_search.return_value = mock_grid_search_instance
        
        # Create sample data for training
        X = np.random.rand(100, 10)
        y = np.random.randint(0, 2, 100)
        selected_features = np.array(['feature1', 'feature2', 'feature3'])
        
        # Test training
        model, score = self.trainer.train_model_with_cv(X, y, selected_features)
        
        self.assertIsNotNone(model)
        self.assertIsInstance(score, float)
        self.assertGreater(score, 0)
    
    @patch('src.ml_model.trainer.accuracy_score')
    @patch('src.ml_model.trainer.roc_auc_score')
    @patch('src.ml_model.trainer.confusion_matrix')
    def test_evaluate_model(self, mock_cm, mock_roc_auc, mock_accuracy):
        """Test model evaluation (mocked)"""
        # Mock evaluation metrics
        mock_accuracy.return_value = 0.85
        mock_roc_auc.return_value = 0.92
        mock_cm.return_value = np.array([[45, 5], [8, 42]])
        
        # Mock model
        mock_model = Mock()
        mock_model.predict.return_value = np.random.randint(0, 2, 50)
        mock_model.predict_proba.return_value = np.column_stack([
            np.random.rand(50), np.random.rand(50)
        ])
        mock_model.feature_importances_ = np.random.rand(10)
        
        # Sample data
        X_train = np.random.rand(80, 10)
        X_test = np.random.rand(20, 10)
        y_train = np.random.randint(0, 2, 80)
        y_test = np.random.randint(0, 2, 20)
        selected_features = np.array([f'feature_{i}' for i in range(10)])
        
        # Test evaluation
        results = self.trainer.evaluate_model(
            mock_model, X_train, X_test, y_train, y_test, selected_features
        )
        
        self.assertIsInstance(results, dict)
        self.assertIn('train_accuracy', results)
        self.assertIn('test_accuracy', results)
        self.assertIn('test_roc_auc', results)
        self.assertIn('confusion_matrix', results)
        self.assertIn('feature_importance', results)
        
        # Verify metric values
        self.assertEqual(results['train_accuracy'], 0.85)
        self.assertEqual(results['test_accuracy'], 0.85)
        self.assertEqual(results['test_roc_auc'], 0.92)
    
    @patch('src.ml_model.trainer.joblib.dump')
    def test_save_model(self, mock_dump):
        """Test model saving"""
        # Mock model and artifacts
        self.trainer.model = Mock()
        self.trainer.scaler = Mock()
        self.trainer.feature_selector = Mock()
        
        selected_features = np.array(['feature1', 'feature2'])
        evaluation_results = {
            'test_accuracy': 0.85,
            'test_roc_auc': 0.92
        }
        
        # Test saving
        self.trainer.save_model(selected_features, evaluation_results)
        
        # Verify joblib.dump was called
        mock_dump.assert_called_once()
    
    def test_preprocess_data_with_missing_columns(self):
        """Test data preprocessing with missing columns"""
        # Create data with missing some expected columns
        incomplete_data = self.sample_data.drop(columns=['has_login_form', 'ssl_present'])
        
        # This should handle missing columns gracefully
        X, y, selected_features = self.trainer.preprocess_data(incomplete_data)
        
        self.assertIsInstance(X, np.ndarray)
        self.assertIsInstance(y, np.ndarray)
        self.assertIsInstance(selected_features, np.ndarray)


class TestPredictor(unittest.TestCase):
    """Test prediction functionality"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.predictor = Predictor()
        self.temp_dir = tempfile.mkdtemp()
    
    def tearDown(self):
        """Clean up test fixtures"""
        shutil.rmtree(self.temp_dir)
    
    @patch('src.ml_model.predictor.joblib.load')
    def test_load_model_success(self, mock_joblib_load):
        """Test successful model loading"""
        # Mock model artifacts
        mock_artifacts = {
            'model': Mock(),
            'scaler': Mock(),
            'feature_selector': Mock(),
            'selected_features': np.array(['feature1', 'feature2', 'feature3'])
        }
        mock_joblib_load.return_value = mock_artifacts
        
        # Mock MODEL_PATH exists
        with patch('src.ml_model.predictor.MODEL_PATH.exists', return_value=True):
            success = self.predictor.load_model()
        
        self.assertTrue(success)
        self.assertIsNotNone(self.predictor.model)
        self.assertIsNotNone(self.predictor.scaler)
        self.assertIsNotNone(self.predictor.selected_features)
    
    @patch('src.ml_model.predictor.joblib.load')
    def test_load_model_failure(self, mock_joblib_load):
        """Test model loading failure"""
        mock_joblib_load.side_effect = Exception("File not found")
        
        # Mock MODEL_PATH exists
        with patch('src.ml_model.predictor.MODEL_PATH.exists', return_value=True):
            success = self.predictor.load_model()
        
        self.assertFalse(success)
    
    def test_load_model_no_file(self):
        """Test model loading when file doesn't exist"""
        with patch('src.ml_model.predictor.MODEL_PATH.exists', return_value=False):
            success = self.predictor.load_model()
        
        self.assertFalse(success)
    
    @patch('src.ml_model.predictor.URLFeatureExtractor')
    @patch('src.ml_model.predictor.ContentFeatureExtractor')
    @patch('src.ml_model.predictor.NetworkFeatureExtractor')
    @patch('src.ml_model.predictor.DomainCrawler')
    @patch('src.ml_model.predictor.WHOISClient')
    @patch('src.ml_model.predictor.SSLChecker')
    def test_extract_all_features(self, mock_ssl, mock_whois, mock_crawler, 
                                 mock_network, mock_content, mock_url):
        """Test complete feature extraction"""
        # Mock feature extractors
        mock_url_instance = Mock()
        mock_url_instance.extract_features.return_value = {'url_feature1': 1, 'url_feature2': 2}
        mock_url.return_value = mock_url_instance
        
        mock_content_instance = Mock()
        mock_content_instance.extract_features.return_value = {'content_feature1': 1}
        mock_content.return_value = mock_content_instance
        
        mock_network_instance = Mock()
        mock_network_instance.extract_features.return_value = {'network_feature1': 1}
        mock_network.return_value = mock_network_instance
        
        # Mock data collectors
        mock_crawler_instance = Mock()
        mock_crawler_instance.crawl_domain.return_value = {
            'success': True,
            'content': '<html>test</html>'
        }
        mock_crawler_instance.get_dns_info.return_value = {'ip_address': '192.168.1.1'}
        mock_crawler.return_value = mock_crawler_instance
        
        mock_whois_instance = Mock()
        mock_whois_instance.get_whois_info.return_value = {'domain_age_days': 100}
        mock_whois.return_value = mock_whois_instance
        
        mock_ssl_instance = Mock()
        mock_ssl_instance.get_ssl_info.return_value = {'ssl_present': True}
        mock_ssl.return_value = mock_ssl_instance
        
        # Test feature extraction
        url = "https://example.com"
        features = self.predictor.extract_all_features(url)
        
        self.assertIsInstance(features, dict)
        self.assertIn('url_feature1', features)
        self.assertIn('content_feature1', features)
        self.assertIn('network_feature1', features)
        self.assertIn('analysis_timestamp', features)
    
    def test_prepare_features(self):
        """Test feature preparation for prediction"""
        # Mock predictor state
        self.predictor.scaler = Mock()
        self.predictor.scaler.transform.return_value = np.array([[1, 2, 3]])
        
        self.predictor.feature_selector = Mock()
        self.predictor.feature_selector.transform.return_value = np.array([[1, 2]])
        
        self.predictor.selected_features = np.array(['feature1', 'feature2', 'feature3'])
        
        # Test features
        input_features = {
            'feature1': 1,
            'feature2': 2,
            'feature3': 3,
            'extra_feature': 4  # This should be ignored
        }
        
        prepared_features = self.predictor.prepare_features(input_features)
        
        self.assertIsInstance(prepared_features, np.ndarray)
        self.assertEqual(prepared_features.shape, (1, 2))  # After feature selection
    
    def test_get_confidence_level(self):
        """Test confidence level calculation"""
        # High probability
        self.assertEqual(self.predictor.get_confidence_level(0.95), 'high')
        self.assertEqual(self.predictor.get_confidence_level(0.85), 'high')
        
        # Medium probability
        self.assertEqual(self.predictor.get_confidence_level(0.75), 'medium')
        self.assertEqual(self.predictor.get_confidence_level(0.65), 'medium')
        
        # Low probability
        self.assertEqual(self.predictor.get_confidence_level(0.55), 'low')
        self.assertEqual(self.predictor.get_confidence_level(0.45), 'low')
        
        # Very low probability
        self.assertEqual(self.predictor.get_confidence_level(0.35), 'very_low')
        self.assertEqual(self.predictor.get_confidence_level(0.10), 'very_low')
    
    def test_assess_risk(self):
        """Test risk assessment"""
        # Features indicating high risk
        high_risk_features = {
            'is_idn': 1,
            'has_phishing_keywords': 1,
            'is_suspicious_tld': 1,
            'has_login_form': 1,
            'has_password_field': 1,
            'is_recently_registered': 1,
            'is_whois_protected': 1,
            'ssl_present': 0
        }
        
        probability = 0.8
        risk_assessment = self.predictor.assess_risk(high_risk_features, probability)
        
        self.assertIsInstance(risk_assessment, dict)
        self.assertIn('risk_score', risk_assessment)
        self.assertIn('risk_level', risk_assessment)
        self.assertIn('risk_factors', risk_assessment)
        self.assertIn('risk_factors_count', risk_assessment)
        
        self.assertGreater(risk_assessment['risk_score'], probability)  # Should be boosted by risk factors
        self.assertEqual(risk_assessment['risk_level'], 'high')
        self.assertGreater(risk_assessment['risk_factors_count'], 0)
    
    @patch('src.ml_model.predictor.Predictor.extract_all_features')
    @patch('src.ml_model.predictor.Predictor.prepare_features')
    def test_predict(self, mock_prepare, mock_extract):
        """Test prediction method"""
        # Mock model
        self.predictor.model = Mock()
        self.predictor.model.predict.return_value = np.array([1])  # Phishing
        self.predictor.model.predict_proba.return_value = np.array([[0.2, 0.8]])
        
        # Mock feature extraction and preparation
        mock_extract.return_value = {'feature1': 1, 'feature2': 2}
        mock_prepare.return_value = np.array([[1, 2]])
        
        # Test prediction
        prediction, probability, features, confidence, risk_assessment = self.predictor.predict("https://example.com")
        
        self.assertEqual(prediction, 1)
        self.assertEqual(probability, 0.8)
        self.assertIsInstance(features, dict)
        self.assertIsInstance(confidence, str)
        self.assertIsInstance(risk_assessment, dict)
    
    def test_batch_predict(self):
        """Test batch prediction"""
        # Mock the predict method
        self.predictor.predict = Mock()
        self.predictor.predict.return_value = (
            1, 0.8, {}, 'high', {'risk_level': 'high'}
        )
        
        urls = ["https://example1.com", "https://example2.com", "https://example3.com"]
        results = self.predictor.batch_predict(urls)
        
        self.assertIsInstance(results, list)
        self.assertEqual(len(results), len(urls))
        
        for result in results:
            self.assertIn('url', result)
            self.assertIn('prediction', result)
            self.assertIn('probability', result)
            self.assertIn('timestamp', result)
    
    def test_get_model_info(self):
        """Test model information retrieval"""
        # Mock model artifacts
        self.predictor.model_artifacts = {
            'model': Mock(),
            'training_date': '2024-01-01',
            'selected_features': np.array(['feature1', 'feature2']),
            'best_params': {'n_estimators': 100},
            'evaluation_results': {'accuracy': 0.85}
        }
        
        self.predictor.model = Mock()
        self.predictor.model.__class__.__name__ = 'RandomForestClassifier'
        
        model_info = self.predictor.get_model_info()
        
        self.assertIsInstance(model_info, dict)
        self.assertIn('model_type', model_info)
        self.assertIn('training_date', model_info)
        self.assertIn('feature_count', model_info)
        self.assertIn('selected_features', model_info)


class TestModelIntegration(unittest.TestCase):
    """Integration tests for model training and prediction"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.temp_dir = tempfile.mkdtemp()
        
    def tearDown(self):
        """Clean up test fixtures"""
        shutil.rmtree(self.temp_dir)
    
    def test_complete_training_prediction_flow(self):
        """Test complete training and prediction flow with mock data"""
        # Create trainer
        trainer = ModelTrainer()
        
        # Create realistic sample data
        np.random.seed(42)
        n_samples = 200
        
        # Create feature data
        features_data = {
            'url_length': np.random.randint(10, 100, n_samples),
            'num_dots': np.random.randint(1, 10, n_samples),
            'num_hyphens': np.random.randint(0, 5, n_samples),
            'domain_length': np.random.randint(5, 50, n_samples),
            'num_subdomains': np.random.randint(0, 5, n_samples),
            'has_login_form': np.random.randint(0, 2, n_samples),
            'has_password_field': np.random.randint(0, 2, n_samples),
            'ssl_present': np.random.randint(0, 2, n_samples),
            'domain_age_days': np.random.randint(1, 365*3, n_samples),
            'is_whois_protected': np.random.randint(0, 2, n_samples),
            'label': np.random.randint(0, 2, n_samples)
        }
        
        training_data = pd.DataFrame(features_data)
        
        # Save to temporary file
        data_path = os.path.join(self.temp_dir, 'training_data.csv')
        training_data.to_csv(data_path, index=False)
        
        # Mock the actual training to avoid long execution
        with patch.object(trainer, 'train_model_with_cv') as mock_train:
            mock_model = Mock()
            mock_score = 0.85
            mock_train.return_value = (mock_model, mock_score)
            
            # Test training
            model, selected_features, accuracy = trainer.train(data_path)
            
            self.assertIsNotNone(model)
            self.assertIsNotNone(selected_features)
            self.assertIsInstance(accuracy, float)
    
    @patch('src.ml_model.predictor.joblib.load')
    def test_prediction_with_mock_model(self, mock_joblib_load):
        """Test prediction with a mock trained model"""
        # Create mock model artifacts
        mock_artifacts = {
            'model': Mock(),
            'scaler': Mock(),
            'feature_selector': Mock(),
            'selected_features': np.array(['url_length', 'num_dots', 'domain_length']),
            'training_date': '2024-01-01'
        }
        
        # Configure mocks
        mock_artifacts['model'].predict.return_value = np.array([1])
        mock_artifacts['model'].predict_proba.return_value = np.array([[0.3, 0.7]])
        mock_artifacts['scaler'].transform.return_value = np.array([[1, 2, 3]])
        mock_artifacts['feature_selector'].transform.return_value = np.array([[1, 2]])
        
        mock_joblib_load.return_value = mock_artifacts
        
        # Create predictor and load mock model
        predictor = Predictor()
        with patch('src.ml_model.predictor.MODEL_PATH.exists', return_value=True):
            predictor.load_model()
        
        # Mock feature extraction
        with patch.object(predictor, 'extract_all_features') as mock_extract:
            mock_extract.return_value = {
                'url_length': 50,
                'num_dots': 3,
                'domain_length': 15,
                'extra_feature': 100  # Should be ignored
            }
            
            # Test prediction
            prediction, probability, features, confidence, risk_assessment = predictor.predict("https://example.com")
            
            self.assertEqual(prediction, 1)
            self.assertEqual(probability, 0.7)
            self.assertIsInstance(features, dict)
            self.assertIsInstance(confidence, str)
            self.assertIsInstance(risk_assessment, dict)


if __name__ == '__main__':
    # Run tests
    unittest.main()