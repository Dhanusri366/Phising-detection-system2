import pandas as pd
import time
from datetime import datetime, timedelta
import logging
import json
import os
from typing import Dict, List, Any

from config import MONITORING_PERIOD_DAYS, CHECK_INTERVAL_HOURS, DATA_DIR, RESULTS_DIR
from src.ml_model.predictor import Predictor
from src.data_collection.crawler import DomainCrawler

class DomainMonitor:
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.predictor = Predictor()
        self.crawler = DomainCrawler()
        self.monitoring_file = os.path.join(DATA_DIR, 'monitored_domains.json')
        self.alerts_file = os.path.join(RESULTS_DIR, 'alerts.json')
        self.monitored_domains = {}
        
        self.load_monitored_domains()
    
    def load_monitored_domains(self):
        """Load the list of monitored domains"""
        try:
            if os.path.exists(self.monitoring_file):
                with open(self.monitoring_file, 'r') as f:
                    self.monitored_domains = json.load(f)
                self.logger.info(f"Loaded {len(self.monitored_domains)} monitored domains")
            else:
                self.monitored_domains = {}
                self.logger.info("No existing monitored domains found")
        except Exception as e:
            self.logger.error(f"Failed to load monitored domains: {str(e)}")
            self.monitored_domains = {}
    
    def save_monitored_domains(self):
        """Save the list of monitored domains"""
        try:
            with open(self.monitoring_file, 'w') as f:
                json.dump(self.monitored_domains, f, indent=2)
            self.logger.debug("Monitored domains saved successfully")
        except Exception as e:
            self.logger.error(f"Failed to save monitored domains: {str(e)}")
    
    def add_domain_to_monitoring(self, domain, reason="suspected", source="system"):
        """Add a domain to monitoring list"""
        if domain not in self.monitored_domains:
            self.monitored_domains[domain] = {
                'added_date': datetime.now().isoformat(),
                'last_checked': None,
                'check_history': [],
                'reason': reason,
                'source': source,
                'status': 'monitoring',
                'alert_count': 0
            }
            self.save_monitored_domains()
            self.logger.info(f"Added {domain} to monitoring list (reason: {reason})")
            return True
        else:
            self.logger.debug(f"Domain {domain} is already being monitored")
            return False
    
    def remove_domain_from_monitoring(self, domain):
        """Remove a domain from monitoring list"""
        if domain in self.monitored_domains:
            del self.monitored_domains[domain]
            self.save_monitored_domains()
            self.logger.info(f"Removed {domain} from monitoring list")
            return True
        else:
            self.logger.warning(f"Domain {domain} not found in monitoring list")
            return False
    
    def check_domain_status(self, domain):
        """Check the current status of a domain"""
        try:
            # Use predictor to check domain
            prediction, probability, features, confidence, risk_assessment = self.predictor.predict(domain)
            
            # Additional checks
            crawl_result = self.crawler.crawl_domain(domain)
            is_active = crawl_result.get('success', False)
            status_code = crawl_result.get('status_code')
            
            status_info = {
                'timestamp': datetime.now().isoformat(),
                'prediction': 'phishing' if prediction == 1 else 'legitimate',
                'probability': probability,
                'confidence': confidence,
                'risk_assessment': risk_assessment,
                'is_active': is_active,
                'status_code': status_code,
                'has_content': crawl_result.get('content') is not None,
                'features_summary': {
                    'is_idn': features.get('is_idn', False),
                    'domain_age_days': features.get('domain_age_days', -1),
                    'has_login_form': features.get('has_login_form', False),
                    'ssl_present': features.get('ssl_present', False)
                }
            }
            
            return status_info
            
        except Exception as e:
            self.logger.error(f"Error checking domain {domain}: {str(e)}")
            return {
                'timestamp': datetime.now().isoformat(),
                'error': str(e),
                'is_active': False,
                'status_code': None
            }
    
    def check_suspected_domains(self):
        """Check all suspected domains"""
        self.logger.info("Starting domain monitoring check...")
        
        results = []
        current_time = datetime.now()
        domains_to_remove = []
        
        for domain, info in self.monitored_domains.items():
            # Check if monitoring period has expired
            added_date = datetime.fromisoformat(info['added_date'])
            monitoring_duration = (current_time - added_date).days
            
            if monitoring_duration > MONITORING_PERIOD_DAYS:
                self.logger.info(f"Monitoring period expired for {domain} ({monitoring_duration} days)")
                domains_to_remove.append(domain)
                continue
            
            # Check if it's time to check this domain
            last_checked = datetime.fromisoformat(info['last_checked']) if info['last_checked'] else None
            if last_checked and (current_time - last_checked) < timedelta(hours=CHECK_INTERVAL_HOURS):
                continue
            
            # Check the domain
            self.logger.info(f"Checking domain: {domain}")
            result = self.check_domain_status(domain)
            
            # Update domain info
            info['last_checked'] = current_time.isoformat()
            info['check_history'].append(result)
            
            # Keep only last 30 checks to prevent file from growing too large
            if len(info['check_history']) > 30:
                info['check_history'] = info['check_history'][-30:]
            
            # Check if domain status has changed to phishing
            is_phishing = result.get('prediction') == 'phishing'
            high_confidence = result.get('confidence') in ['high', 'medium']
            
            if is_phishing and high_confidence and result.get('probability', 0) > 0.7:
                if info['status'] != 'phishing':
                    info['status'] = 'phishing'
                    info['alert_count'] += 1
                    self.generate_alert(domain, result, 'phishing_detected')
            
            # Check if domain became active after being inactive
            if result.get('is_active') and not info.get('was_active', False):
                info['was_active'] = True
                if info['status'] == 'monitoring':
                    self.generate_alert(domain, result, 'domain_became_active')
            
            results.append({
                'domain': domain,
                **result
            })
        
        # Remove expired domains
        for domain in domains_to_remove:
            self.remove_domain_from_monitoring(domain)
        
        # Save updated monitoring info
        self.save_monitored_domains()
        
        # Save results to CSV
        if results:
            results_df = pd.DataFrame(results)
            results_file = os.path.join(RESULTS_DIR, f"monitoring_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv")
            results_df.to_csv(results_file, index=False)
            self.logger.info(f"Monitoring results saved to {results_file}")
        
        self.logger.info(f"Domain monitoring completed. Checked {len(results)} domains.")
        return results
    
    def generate_alert(self, domain, result, alert_type):
        """Generate an alert for a domain"""
        try:
            alert = {
                'timestamp': datetime.now().isoformat(),
                'domain': domain,
                'alert_type': alert_type,
                'severity': 'high' if alert_type == 'phishing_detected' else 'medium',
                'details': result,
                'acknowledged': False
            }
            
            self.logger.warning(f"ALERT: {alert_type} for {domain} (Severity: {alert['severity']})")
            
            # Save alert to file
            alerts = []
            if os.path.exists(self.alerts_file):
                with open(self.alerts_file, 'r') as f:
                    alerts = json.load(f)
            
            alerts.append(alert)
            
            # Keep only last 1000 alerts
            if len(alerts) > 1000:
                alerts = alerts[-1000:]
            
            with open(self.alerts_file, 'w') as f:
                json.dump(alerts, f, indent=2)
            
            # Here you could also send email notifications, webhooks, etc.
            self.send_alert_notification(alert)
            
        except Exception as e:
            self.logger.error(f"Failed to generate alert: {str(e)}")
    
    def send_alert_notification(self, alert):
        """Send alert notification (placeholder for actual notification system)"""
        # This would integrate with email, Slack, webhooks, etc.
        # For now, we just log it
        self.logger.info(f"ALERT NOTIFICATION: {alert}")
    
    def get_monitoring_stats(self):
        """Get statistics about monitored domains"""
        stats = {
            'total_monitored': len(self.monitored_domains),
            'phishing_domains': 0,
            'active_domains': 0,
            'recent_checks': 0
        }
        
        current_time = datetime.now()
        recent_threshold = current_time - timedelta(hours=24)
        
        for domain, info in self.monitored_domains.items():
            if info.get('status') == 'phishing':
                stats['phishing_domains'] += 1
            
            if info.get('last_checked'):
                last_checked = datetime.fromisoformat(info['last_checked'])
                if last_checked > recent_threshold:
                    stats['recent_checks'] += 1
            
            # Check if domain is active based on last check
            if info.get('check_history'):
                last_check = info['check_history'][-1]
                if last_check.get('is_active'):
                    stats['active_domains'] += 1
        
        return stats
    
    def export_monitoring_data(self, output_file=None):
        """Export monitoring data to file"""
        if output_file is None:
            output_file = os.path.join(RESULTS_DIR, f"monitoring_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
        
        try:
            export_data = {
                'export_date': datetime.now().isoformat(),
                'monitored_domains': self.monitored_domains,
                'stats': self.get_monitoring_stats()
            }
            
            with open(output_file, 'w') as f:
                json.dump(export_data, f, indent=2, default=str)
            
            self.logger.info(f"Monitoring data exported to {output_file}")
            return output_file
            
        except Exception as e:
            self.logger.error(f"Failed to export monitoring data: {str(e)}")
            return None