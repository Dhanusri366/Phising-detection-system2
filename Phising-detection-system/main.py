#!/usr/bin/env python3
"""
Phishing Domain Detection System - Main Entry Point
AI-based Monitoring and Detection of Phishing Domains/URLs related to CSEs
"""

import argparse
import pandas as pd
import numpy as np
import joblib
import schedule
import time
from datetime import datetime, timedelta
import logging
import os
import sys
import json

# Add src to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from config import *
from src.utils.logger import setup_logging
from src.data_collection.crawler import DomainCrawler
from src.feature_extraction.url_features import URLFeatureExtractor
from src.feature_extraction.content_features import ContentFeatureExtractor
from src.feature_extraction.network_features import NetworkFeatureExtractor
from src.ml_model.trainer import ModelTrainer
from src.ml_model.predictor import Predictor
from src.monitoring.domain_monitor import DomainMonitor
from src.dashboard.app import create_app


class PhishingDetectionSystem:
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        setup_logging()
        self.crawler = DomainCrawler()
        self.predictor = None
        self.monitor = None
        
    def initialize_system(self):
        """Initialize the system components"""
        try:
            # Create necessary directories
            os.makedirs(DATA_DIR, exist_ok=True)
            os.makedirs(TRAINING_DATA_DIR, exist_ok=True)
            os.makedirs(MOCK_DATA_DIR, exist_ok=True)
            os.makedirs(RESULTS_DIR, exist_ok=True)
            os.makedirs(MODEL_DIR, exist_ok=True)
            os.makedirs(LOG_DIR, exist_ok=True)
            
            # Initialize predictor if model exists
            if os.path.exists(MODEL_PATH):
                self.predictor = Predictor()
                self.logger.info("Predictor initialized with existing model")
            else:
                self.logger.warning("No trained model found. Please train the model first.")
            
            # Initialize monitor
            self.monitor = DomainMonitor()
            
            self.logger.info("Phishing Detection System initialized successfully")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to initialize system: {str(e)}")
            return False

    def train_model(self, data_path=None):
        """Train the phishing detection model"""
        self.logger.info("Starting model training...")
        
        trainer = ModelTrainer()
        try:
            model, feature_columns, score = trainer.train(data_path)
            self.logger.info(f"Model trained successfully with accuracy: {score:.4f}")
            
            # Reinitialize predictor with new model
            self.predictor = Predictor()
            
            return True
        except Exception as e:
            self.logger.error(f"Model training failed: {str(e)}")
            return False

    def monitor_domains(self):
        """Monitor suspected domains"""
        if self.monitor is None:
            self.monitor = DomainMonitor()
            
        self.logger.info("Starting domain monitoring...")
        
        try:
            results = self.monitor.check_suspected_domains()
            self.logger.info(f"Monitoring completed. Checked {len(results)} domains.")
            return True
        except Exception as e:
            self.logger.error(f"Domain monitoring failed: {str(e)}")
            return False

    def process_domains_batch(self, file_path, output_file=None):
        """Process a batch of domains from a file"""
        self.logger.info(f"Processing domains from {file_path}...")
        
        if self.predictor is None:
            self.predictor = Predictor()
        
        try:
            # Read domains from file
            domains = []
            if file_path.endswith('.csv'):
                df = pd.read_csv(file_path)
                if 'domain' in df.columns:
                    domains = df['domain'].tolist()
                elif 'url' in df.columns:
                    domains = df['url'].tolist()
            else:
                with open(file_path, 'r') as f:
                    domains = [line.strip() for line in f if line.strip()]
            
            results = []
            for i, domain in enumerate(domains):
                try:
                    self.logger.info(f"Processing {i+1}/{len(domains)}: {domain}")
                    
                    # Ensure domain has protocol
                    if not domain.startswith(('http://', 'https://')):
                        domain = f"http://{domain}"
                    
                    prediction, probability, features = self.predictor.predict(domain)
                    
                    result = {
                        'domain': domain,
                        'prediction': 'phishing' if prediction == 1 else 'legitimate',
                        'probability': probability,
                        'is_phishing': prediction == 1,
                        'timestamp': datetime.now().isoformat(),
                        'features': features
                    }
                    results.append(result)
                    
                    # Add to monitoring if suspected
                    if probability > 0.3 and prediction == 1:
                        domain_name = domain.replace('http://', '').replace('https://', '').split('/')[0]
                        self.monitor.add_domain_to_monitoring(domain_name, "high_probability_phishing")
                        
                except Exception as e:
                    self.logger.warning(f"Failed to process domain {domain}: {str(e)}")
                    results.append({
                        'domain': domain,
                        'prediction': 'error',
                        'probability': 0,
                        'error': str(e),
                        'timestamp': datetime.now().isoformat()
                    })
            
            # Save results
            if output_file is None:
                output_file = os.path.join(RESULTS_DIR, f"batch_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv")
            
            df_results = pd.DataFrame(results)
            df_results.to_csv(output_file, index=False)
            
            # Save detailed results as JSON
            json_output = output_file.replace('.csv', '.json')
            with open(json_output, 'w') as f:
                # Convert features to serializable format
                for result in results:
                    if 'features' in result:
                        result['features'] = {k: (float(v) if isinstance(v, (np.floating, float)) else v) 
                                            for k, v in result['features'].items()}
                json.dump(results, f, indent=2, default=str)
            
            # Generate summary
            total_domains = len(results)
            phishing_count = sum(1 for r in results if r.get('is_phishing', False))
            error_count = sum(1 for r in results if r.get('prediction') == 'error')
            
            summary = {
                'total_domains': total_domains,
                'phishing_domains': phishing_count,
                'legitimate_domains': total_domains - phishing_count - error_count,
                'error_domains': error_count,
                'phishing_rate': (phishing_count / total_domains * 100) if total_domains > 0 else 0,
                'processing_date': datetime.now().isoformat(),
                'output_files': [output_file, json_output]
            }
            
            summary_file = output_file.replace('.csv', '_summary.json')
            with open(summary_file, 'w') as f:
                json.dump(summary, f, indent=2)
            
            self.logger.info(f"Batch processing completed. Results saved to {output_file}")
            self.logger.info(f"Summary: {summary}")
            
            return True
            
        except Exception as e:
            self.logger.error(f"Batch processing failed: {str(e)}")
            return False

    def check_single_domain(self, domain):
        """Check a single domain"""
        if self.predictor is None:
            self.predictor = Predictor()
        
        try:
            # Ensure domain has protocol
            if not domain.startswith(('http://', 'https://')):
                domain = f"http://{domain}"
            
            prediction, probability, features = self.predictor.predict(domain)
            
            result = {
                'domain': domain,
                'prediction': 'phishing' if prediction == 1 else 'legitimate',
                'probability': probability,
                'is_phishing': prediction == 1,
                'timestamp': datetime.now().isoformat(),
                'confidence': 'high' if probability > 0.8 else 'medium' if probability > 0.6 else 'low'
            }
            
            # Add to monitoring if suspected
            if probability > 0.3 and prediction == 1:
                domain_name = domain.replace('http://', '').replace('https://', '').split('/')[0]
                self.monitor.add_domain_to_monitoring(domain_name, "suspected_phishing")
            
            return result
            
        except Exception as e:
            self.logger.error(f"Failed to check domain {domain}: {str(e)}")
            return {
                'domain': domain,
                'prediction': 'error',
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }

    def run_dashboard(self, host='0.0.0.0', port=5000):
        """Start the web dashboard"""
        self.logger.info(f"Starting web dashboard on {host}:{port}")
        
        app = create_app()
        app.run(host=host, port=port, debug=False)

    def schedule_tasks(self):
        """Run scheduled tasks"""
        self.logger.info("Starting scheduled tasks...")
        
        # Schedule regular tasks
        schedule.every().day.at("02:00").do(self.monitor_domains)
        schedule.every(6).hours.do(self.monitor_domains)
        schedule.every().sunday.at("03:00").do(self.train_model)
        
        self.logger.info("Scheduler started. Tasks scheduled:")
        self.logger.info("- Domain monitoring: Daily at 02:00 and every 6 hours")
        self.logger.info("- Model retraining: Weekly on Sunday at 03:00")
        
        try:
            while True:
                schedule.run_pending()
                time.sleep(60)
        except KeyboardInterrupt:
            self.logger.info("Scheduler stopped by user.")

    def generate_report(self, report_type='daily'):
        """Generate a system report"""
        self.logger.info(f"Generating {report_type} report...")
        
        try:
            report = {
                'report_type': report_type,
                'generated_at': datetime.now().isoformat(),
                'system_status': 'operational'
            }
            
            # Add domain statistics
            results_files = [f for f in os.listdir(RESULTS_DIR) if f.startswith('monitoring_results_') and f.endswith('.csv')]
            if results_files:
                latest_file = max(results_files)
                df = pd.read_csv(os.path.join(RESULTS_DIR, latest_file))
                
                report['domain_statistics'] = {
                    'total_domains': len(df),
                    'phishing_domains': len(df[df['is_phishing'] == True]) if 'is_phishing' in df.columns else 0,
                    'last_scan_date': datetime.fromtimestamp(os.path.getmtime(os.path.join(RESULTS_DIR, latest_file))).isoformat()
                }
            
            # Add monitoring statistics
            monitoring_file = os.path.join(DATA_DIR, 'monitored_domains.json')
            if os.path.exists(monitoring_file):
                with open(monitoring_file, 'r') as f:
                    monitored_domains = json.load(f)
                report['monitoring_statistics'] = {
                    'monitored_domains': len(monitored_domains),
                    'recent_alerts': sum(1 for domain, info in monitored_domains.items() 
                                       if info.get('status') == 'phishing')
                }
            
            # Save report
            report_file = os.path.join(RESULTS_DIR, f"{report_type}_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
            with open(report_file, 'w') as f:
                json.dump(report, f, indent=2)
            
            self.logger.info(f"Report generated: {report_file}")
            return report_file
            
        except Exception as e:
            self.logger.error(f"Failed to generate report: {str(e)}")
            return None


def main():
    """Main function"""
    system = PhishingDetectionSystem()
    
    parser = argparse.ArgumentParser(description='Phishing Domain Detection System')
    parser.add_argument('--init', action='store_true', help='Initialize the system')
    parser.add_argument('--train', action='store_true', help='Train the model')
    parser.add_argument('--train-file', type=str, help='Path to training data file')
    parser.add_argument('--monitor', action='store_true', help='Monitor suspected domains')
    parser.add_argument('--process', type=str, help='Process domains from a file')
    parser.add_argument('--output', type=str, help='Output file for batch processing')
    parser.add_argument('--check', type=str, help='Check a single domain')
    parser.add_argument('--dashboard', action='store_true', help='Start web dashboard')
    parser.add_argument('--host', type=str, default='0.0.0.0', help='Dashboard host (default: 0.0.0.0)')
    parser.add_argument('--port', type=int, default=5000, help='Dashboard port (default: 5000)')
    parser.add_argument('--schedule', action='store_true', help='Run scheduled tasks')
    parser.add_argument('--report', type=str, choices=['daily', 'weekly'], help='Generate report')
    
    args = parser.parse_args()
    
    # Initialize system if needed
    if any([args.init, args.train, args.monitor, args.process, args.check, args.dashboard, args.schedule, args.report]):
        if not system.initialize_system():
            print("Failed to initialize system. Exiting.")
            return
    
    if args.init:
        print("System initialized successfully.")
    
    if args.train:
        data_path = args.train_file or os.path.join(TRAINING_DATA_DIR, 'training_data.csv')
        success = system.train_model(data_path)
        print(f"Model training: {'SUCCESS' if success else 'FAILED'}")
    
    if args.monitor:
        success = system.monitor_domains()
        print(f"Domain monitoring: {'SUCCESS' if success else 'FAILED'}")
    
    if args.process:
        success = system.process_domains_batch(args.process, args.output)
        print(f"Batch processing: {'SUCCESS' if success else 'FAILED'}")
    
    if args.check:
        result = system.check_single_domain(args.check)
        print(f"Domain check result: {json.dumps(result, indent=2)}")
    
    if args.dashboard:
        system.run_dashboard(args.host, args.port)
    
    if args.schedule:
        system.schedule_tasks()
    
    if args.report:
        report_file = system.generate_report(args.report)
        if report_file:
            print(f"Report generated: {report_file}")
        else:
            print("Failed to generate report")
    
    if not any(vars(args).values()):
        parser.print_help()
        print("\nExamples:")
        print("  python main.py --init --train          # Initialize and train model")
        print("  python main.py --check example.com     # Check single domain")
        print("  python main.py --process domains.txt   # Process domains from file")
        print("  python main.py --dashboard            # Start web interface")
        print("  python main.py --schedule             # Run scheduled tasks")


if __name__ == "__main__":
    main()