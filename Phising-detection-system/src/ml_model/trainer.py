import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.model_selection import train_test_split, cross_val_score, GridSearchCV
from sklearn.metrics import classification_report, accuracy_score, roc_auc_score, confusion_matrix
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.feature_selection import SelectKBest, f_classif
from imblearn.over_sampling import SMOTE
from imblearn.under_sampling import RandomUnderSampler
from imblearn.pipeline import Pipeline
import joblib
import logging
from datetime import datetime
import os
import json

from config import MODEL_PATH, FEATURE_SET, MODEL_CONFIG, EVALUATION_METRICS

class ModelTrainer:
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.model = None
        self.scaler = StandardScaler()
        self.feature_selector = None
        self.best_params = None
        
    def load_training_data(self, data_path):
        """Load training data from CSV file"""
        try:
            if data_path.endswith('.csv'):
                data = pd.read_csv(data_path)
            elif data_path.endswith('.json'):
                data = pd.read_json(data_path)
            else:
                raise ValueError("Unsupported file format. Use CSV or JSON.")
                
            self.logger.info(f"Loaded training data with {len(data)} samples")
            self.logger.info(f"Data columns: {list(data.columns)}")
            self.logger.info(f"Label distribution:\n{data['label'].value_counts()}")
            
            return data
            
        except Exception as e:
            self.logger.error(f"Failed to load training data from {data_path}: {str(e)}")
            raise
    
    def preprocess_data(self, data):
        """Preprocess the training data"""
        self.logger.info("Preprocessing training data...")
        
        # Handle missing values
        data = data.fillna(0)
        
        # Ensure we have the required columns
        required_columns = FEATURE_SET + ['label']
        missing_columns = set(required_columns) - set(data.columns)
        if missing_columns:
            self.logger.warning(f"Missing columns in data: {missing_columns}")
            # Add missing columns with default values
            for col in missing_columns:
                if col != 'label':
                    data[col] = 0
        
        # Select only the required features
        available_features = [f for f in FEATURE_SET if f in data.columns]
        X = data[available_features]
        y = data['label']
        
        self.logger.info(f"Using {len(available_features)} features for training")
        self.logger.info(f"Features: {available_features}")
        
        # Handle categorical features (if any)
        categorical_features = X.select_dtypes(include=['object']).columns
        if len(categorical_features) > 0:
            self.logger.info(f"Encoding categorical features: {list(categorical_features)}")
            label_encoders = {}
            for col in categorical_features:
                le = LabelEncoder()
                X[col] = le.fit_transform(X[col].astype(str))
                label_encoders[col] = le
        
        # Handle class imbalance
        self.logger.info(f"Class distribution before balancing: {y.value_counts().to_dict()}")
        
        # Use SMOTE for oversampling minority class
        smote = SMOTE(random_state=42)
        X_resampled, y_resampled = smote.fit_resample(X, y)
        
        self.logger.info(f"Class distribution after SMOTE: {pd.Series(y_resampled).value_counts().to_dict()}")
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X_resampled)
        
        # Feature selection
        self.feature_selector = SelectKBest(score_func=f_classif, k=min(50, len(available_features)))
        X_selected = self.feature_selector.fit_transform(X_scaled, y_resampled)
        
        selected_features = np.array(available_features)[self.feature_selector.get_support()]
        self.logger.info(f"Selected {len(selected_features)} best features")
        self.logger.info(f"Selected features: {list(selected_features)}")
        
        return X_selected, y_resampled, selected_features
    
    def train_model_with_cv(self, X, y, selected_features):
        """Train model with cross-validation and hyperparameter tuning"""
        self.logger.info("Training model with cross-validation...")
        
        # Define models and their parameter grids
        models = {
            'RandomForest': {
                'model': RandomForestClassifier(random_state=42),
                'params': {
                    'n_estimators': [50, 100, 200],
                    'max_depth': [10, 20, None],
                    'min_samples_split': [2, 5, 10],
                    'min_samples_leaf': [1, 2, 4],
                    'class_weight': ['balanced', None]
                }
            },
            'GradientBoosting': {
                'model': GradientBoostingClassifier(random_state=42),
                'params': {
                    'n_estimators': [50, 100, 200],
                    'learning_rate': [0.01, 0.1, 0.2],
                    'max_depth': [3, 5, 7],
                    'min_samples_split': [2, 5],
                    'min_samples_leaf': [1, 2]
                }
            }
        }
        
        best_model = None
        best_score = 0
        best_model_name = ""
        best_params = {}
        
        for name, config in models.items():
            self.logger.info(f"Training {name} model...")
            
            # Use GridSearchCV for hyperparameter tuning
            grid_search = GridSearchCV(
                config['model'],
                config['params'],
                cv=5,
                scoring='roc_auc',
                n_jobs=-1,
                verbose=1
            )
            
            grid_search.fit(X, y)
            
            # Cross-validation scores
            cv_scores = cross_val_score(grid_search.best_estimator_, X, y, cv=5, scoring='roc_auc')
            mean_cv_score = np.mean(cv_scores)
            
            self.logger.info(f"{name} - Best params: {grid_search.best_params_}")
            self.logger.info(f"{name} - CV ROC-AUC: {mean_cv_score:.4f} (+/- {np.std(cv_scores) * 2:.4f})")
            
            if mean_cv_score > best_score:
                best_score = mean_cv_score
                best_model = grid_search.best_estimator_
                best_model_name = name
                best_params = grid_search.best_params_
        
        self.logger.info(f"Selected {best_model_name} as the best model with ROC-AUC: {best_score:.4f}")
        self.best_params = best_params
        
        return best_model, best_score
    
    def evaluate_model(self, model, X_train, X_test, y_train, y_test, selected_features):
        """Evaluate the trained model"""
        self.logger.info("Evaluating model performance...")
        
        # Predictions
        y_train_pred = model.predict(X_train)
        y_test_pred = model.predict(X_test)
        y_test_prob = model.predict_proba(X_test)[:, 1]
        
        # Calculate metrics
        train_accuracy = accuracy_score(y_train, y_train_pred)
        test_accuracy = accuracy_score(y_test, y_test_pred)
        test_roc_auc = roc_auc_score(y_test, y_test_prob)
        
        # Confusion matrix
        cm = confusion_matrix(y_test, y_test_pred)
        
        # Classification report
        class_report = classification_report(y_test, y_test_pred, output_dict=True)
        
        # Feature importance
        if hasattr(model, 'feature_importances_'):
            feature_importance = dict(zip(selected_features, model.feature_importances_))
            top_features = sorted(feature_importance.items(), key=lambda x: x[1], reverse=True)[:10]
        else:
            feature_importance = {}
            top_features = []
        
        evaluation_results = {
            'train_accuracy': train_accuracy,
            'test_accuracy': test_accuracy,
            'test_roc_auc': test_roc_auc,
            'confusion_matrix': cm.tolist(),
            'classification_report': class_report,
            'feature_importance': feature_importance,
            'top_features': top_features,
            'evaluation_date': datetime.now().isoformat()
        }
        
        self.logger.info(f"Train Accuracy: {train_accuracy:.4f}")
        self.logger.info(f"Test Accuracy: {test_accuracy:.4f}")
        self.logger.info(f"Test ROC-AUC: {test_roc_auc:.4f}")
        self.logger.info(f"Confusion Matrix:\n{cm}")
        self.logger.info(f"Top 10 Features: {top_features}")
        
        return evaluation_results
    
    def train(self, data_path=None):
        """Train the phishing detection model"""
        try:
            # Load data
            if data_path is None:
                data_path = os.path.join('data', 'training', 'training_data.csv')
            
            data = self.load_training_data(data_path)
            
            # Preprocess data
            X, y, selected_features = self.preprocess_data(data)
            
            # Split data
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )
            
            # Train model with cross-validation
            model, cv_score = self.train_model_with_cv(X_train, y_train, selected_features)
            
            # Evaluate model
            evaluation_results = self.evaluate_model(model, X_train, X_test, y_train, y_test, selected_features)
            
            # Set the final model
            self.model = model
            
            # Save model and artifacts
            self.save_model(selected_features, evaluation_results)
            
            return model, selected_features, evaluation_results['test_accuracy']
            
        except Exception as e:
            self.logger.error(f"Model training failed: {str(e)}")
            raise
    
    def save_model(self, selected_features, evaluation_results):
        """Save the trained model and artifacts"""
        try:
            # Create models directory if it doesn't exist
            os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
            
            # Save model and artifacts
            model_artifacts = {
                'model': self.model,
                'scaler': self.scaler,
                'feature_selector': self.feature_selector,
                'selected_features': selected_features,
                'best_params': self.best_params,
                'evaluation_results': evaluation_results,
                'training_date': datetime.now().isoformat(),
                'feature_set': FEATURE_SET
            }
            
            joblib.dump(model_artifacts, MODEL_PATH)
            
            # Save evaluation results separately
            eval_path = MODEL_PATH.replace('.pkl', '_evaluation.json')
            with open(eval_path, 'w') as f:
                json.dump(evaluation_results, f, indent=2, default=str)
            
            self.logger.info(f"Model saved to {MODEL_PATH}")
            self.logger.info(f"Evaluation results saved to {eval_path}")
            
        except Exception as e:
            self.logger.error(f"Failed to save model: {str(e)}")
            raise