import smtplib
import json
import logging
from datetime import datetime
from email.mime.text import MimeText
from email.mime.multipart import MimeMultipart
import os
from typing import Dict, List, Any

from config import RESULTS_DIR

class AlertSystem:
    def __init__(self, config_file=None):
        self.logger = logging.getLogger(__name__)
        self.alerts_file = os.path.join(RESULTS_DIR, 'alerts.json')
        self.config = self.load_config(config_file)
        
    def load_config(self, config_file):
        """Load alert system configuration"""
        default_config = {
            'email': {
                'enabled': False,
                'smtp_server': 'smtp.gmail.com',
                'smtp_port': 587,
                'username': '',
                'password': '',
                'from_address': 'alerts@phishing-detection.com',
                'to_addresses': ['admin@company.com']
            },
            'webhook': {
                'enabled': False,
                'url': '',
                'headers': {'Content-Type': 'application/json'}
            },
            'log_file': {
                'enabled': True,
                'file_path': self.alerts_file
            },
            'alert_thresholds': {
                'high': 0.8,
                'medium': 0.6,
                'low': 0.4
            }
        }
        
        if config_file and os.path.exists(config_file):
            try:
                with open(config_file, 'r') as f:
                    user_config = json.load(f)
                # Merge with default config
                default_config.update(user_config)
            except Exception as e:
                self.logger.error(f"Failed to load alert config: {str(e)}")
        
        return default_config
    
    def send_alert(self, alert_data):
        """Send alert through configured channels"""
        try:
            # Validate alert data
            if not self.validate_alert(alert_data):
                self.logger.error("Invalid alert data")
                return False
            
            # Log alert to file
            if self.config['log_file']['enabled']:
                self.log_to_file(alert_data)
            
            # Send email alert
            if self.config['email']['enabled'] and alert_data.get('severity') in ['high', 'medium']:
                self.send_email_alert(alert_data)
            
            # Send webhook alert
            if self.config['webhook']['enabled']:
                self.send_webhook_alert(alert_data)
            
            self.logger.info(f"Alert sent for {alert_data.get('domain', 'unknown')}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to send alert: {str(e)}")
            return False
    
    def validate_alert(self, alert_data):
        """Validate alert data"""
        required_fields = ['timestamp', 'domain', 'alert_type', 'severity']
        
        for field in required_fields:
            if field not in alert_data:
                self.logger.error(f"Missing required field: {field}")
                return False
        
        if alert_data['severity'] not in ['low', 'medium', 'high']:
            self.logger.error(f"Invalid severity: {alert_data['severity']}")
            return False
        
        return True
    
    def log_to_file(self, alert_data):
        """Log alert to file"""
        try:
            alerts = []
            
            # Load existing alerts
            if os.path.exists(self.alerts_file):
                with open(self.alerts_file, 'r') as f:
                    alerts = json.load(f)
            
            # Add new alert
            alerts.append(alert_data)
            
            # Keep only last 1000 alerts
            if len(alerts) > 1000:
                alerts = alerts[-1000:]
            
            # Save alerts
            with open(self.alerts_file, 'w') as f:
                json.dump(alerts, f, indent=2)
            
        except Exception as e:
            self.logger.error(f"Failed to log alert to file: {str(e)}")
    
    def send_email_alert(self, alert_data):
        """Send email alert"""
        try:
            config = self.config['email']
            
            # Create message
            msg = MimeMultipart()
            msg['From'] = config['from_address']
            msg['To'] = ', '.join(config['to_addresses'])
            msg['Subject'] = f"Phishing Alert: {alert_data['domain']} - {alert_data['severity'].upper()}"
            
            # Create email body
            body = self.format_email_body(alert_data)
            msg.attach(MimeText(body, 'html'))
            
            # Send email
            with smtplib.SMTP(config['smtp_server'], config['smtp_port']) as server:
                server.starttls()
                server.login(config['username'], config['password'])
                server.send_message(msg)
            
            self.logger.info(f"Email alert sent for {alert_data['domain']}")
            
        except Exception as e:
            self.logger.error(f"Failed to send email alert: {str(e)}")
    
    def format_email_body(self, alert_data):
        """Format email body for alert"""
        return f"""
        <html>
        <body>
            <h2>Phishing Domain Alert</h2>
            <table border="1" style="border-collapse: collapse; width: 100%;">
                <tr><td style="padding: 8px; background-color: #f2f2f2;"><strong>Domain</strong></td><td style="padding: 8px;">{alert_data['domain']}</td></tr>
                <tr><td style="padding: 8px; background-color: #f2f2f2;"><strong>Alert Type</strong></td><td style="padding: 8px;">{alert_data['alert_type']}</td></tr>
                <tr><td style="padding: 8px; background-color: #f2f2f2;"><strong>Severity</strong></td><td style="padding: 8px; color: {'red' if alert_data['severity'] == 'high' else 'orange' if alert_data['severity'] == 'medium' else 'green'}">{alert_data['severity'].upper()}</td></tr>
                <tr><td style="padding: 8px; background-color: #f2f2f2;"><strong>Timestamp</strong></td><td style="padding: 8px;">{alert_data['timestamp']}</td></tr>
            </table>
            
            <h3>Details:</h3>
            <pre>{json.dumps(alert_data.get('details', {}), indent=2)}</pre>
            
            <p>This alert was generated by the Phishing Detection System.</p>
        </body>
        </html>
        """
    
    def send_webhook_alert(self, alert_data):
        """Send webhook alert"""
        try:
            import requests
            
            config = self.config['webhook']
            
            response = requests.post(
                config['url'],
                json=alert_data,
                headers=config['headers'],
                timeout=10
            )
            
            if response.status_code == 200:
                self.logger.info(f"Webhook alert sent for {alert_data['domain']}")
            else:
                self.logger.error(f"Webhook returned status {response.status_code}: {response.text}")
                
        except ImportError:
            self.logger.error("Requests library not available for webhook alerts")
        except Exception as e:
            self.logger.error(f"Failed to send webhook alert: {str(e)}")
    
    def get_recent_alerts(self, hours=24, severity=None):
        """Get recent alerts"""
        try:
            if not os.path.exists(self.alerts_file):
                return []
            
            with open(self.alerts_file, 'r') as f:
                alerts = json.load(f)
            
            # Filter by time
            cutoff_time = datetime.now().timestamp() - (hours * 3600)
            recent_alerts = [
                alert for alert in alerts 
                if datetime.fromisoformat(alert['timestamp'].replace('Z', '+00:00')).timestamp() > cutoff_time
            ]
            
            # Filter by severity if specified
            if severity:
                recent_alerts = [alert for alert in recent_alerts if alert['severity'] == severity]
            
            return recent_alerts
            
        except Exception as e:
            self.logger.error(f"Failed to get recent alerts: {str(e)}")
            return []
    
    def acknowledge_alert(self, alert_timestamp, acknowledged_by="system"):
        """Acknowledge an alert"""
        try:
            if not os.path.exists(self.alerts_file):
                return False
            
            with open(self.alerts_file, 'r') as f:
                alerts = json.load(f)
            
            # Find and update alert
            for alert in alerts:
                if alert['timestamp'] == alert_timestamp:
                    alert['acknowledged'] = True
                    alert['acknowledged_by'] = acknowledged_by
                    alert['acknowledged_at'] = datetime.now().isoformat()
                    break
            
            # Save updated alerts
            with open(self.alerts_file, 'w') as f:
                json.dump(alerts, f, indent=2)
            
            self.logger.info(f"Alert acknowledged: {alert_timestamp}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to acknowledge alert: {str(e)}")
            return False
    
    def get_alert_stats(self, hours=24):
        """Get alert statistics"""
        recent_alerts = self.get_recent_alerts(hours)
        
        stats = {
            'total_alerts': len(recent_alerts),
            'high_severity': len([a for a in recent_alerts if a['severity'] == 'high']),
            'medium_severity': len([a for a in recent_alerts if a['severity'] == 'medium']),
            'low_severity': len([a for a in recent_alerts if a['severity'] == 'low']),
            'acknowledged': len([a for a in recent_alerts if a.get('acknowledged', False)]),
            'time_period_hours': hours
        }
        
        return stats