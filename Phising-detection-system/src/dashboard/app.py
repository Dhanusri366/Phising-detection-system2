from flask import Flask, render_template, jsonify, request, send_file, session, redirect, url_for
import pandas as pd
import json
import os
from datetime import datetime, timedelta
import logging
from config import RESULTS_DIR, DATA_DIR, DASHBOARD_CONFIG
from src.ml_model.predictor import Predictor
from src.monitoring.domain_monitor import DomainMonitor

def create_app():
    """Create and configure the Flask application"""
    app = Flask(__name__)
    app.config['SECRET_KEY'] = DASHBOARD_CONFIG['secret_key']
    app.config['TEMPLATES_AUTO_RELOAD'] = True
    
    logger = logging.getLogger(__name__)
    
    # Initialize components
    predictor = None
    monitor = None
    
    try:
        predictor = Predictor()
        monitor = DomainMonitor()
        logger.info("Dashboard components initialized successfully")
    except Exception as e:
        logger.error(f"Failed to initialize dashboard components: {str(e)}")
    
    @app.route('/')
    def index():
        """Redirect to dashboard"""
        return redirect(url_for('dashboard'))
    
    @app.route('/dashboard')
    def dashboard():
        """Main dashboard page"""
        return render_template('dashboard.html')
    
    @app.route('/domains')
    def domains():
        """Domain management page"""
        return render_template('domains.html')
    
    @app.route('/alerts')
    def alerts():
        """Alerts management page"""
        return render_template('alerts.html')
    
    @app.route('/api/stats')
    def get_stats():
        """Get system statistics"""
        try:
            stats = {
                'total_domains': 0,
                'phishing_domains': 0,
                'suspected_domains': 0,
                'recent_alerts': 0,
                'last_updated': None,
                'system_status': 'operational'
            }
            
            # Load recent results
            results_files = [f for f in os.listdir(RESULTS_DIR) 
                           if f.startswith('monitoring_results_') and f.endswith('.csv')]
            
            if results_files:
                latest_file = max(results_files)
                df = pd.read_csv(os.path.join(RESULTS_DIR, latest_file))
                
                stats['total_domains'] = len(df)
                stats['phishing_domains'] = len(df[df['is_phishing'] == True]) if 'is_phishing' in df.columns else 0
                stats['last_updated'] = datetime.fromtimestamp(
                    os.path.getmtime(os.path.join(RESULTS_DIR, latest_file))
                ).strftime('%Y-%m-%d %H:%M:%S')
            
            # Count monitored domains
            monitoring_file = os.path.join(DATA_DIR, 'monitored_domains.json')
            if os.path.exists(monitoring_file):
                with open(monitoring_file, 'r') as f:
                    monitored_domains = json.load(f)
                stats['suspected_domains'] = len(monitored_domains)
            
            # Count recent alerts
            alerts_file = os.path.join(RESULTS_DIR, 'alerts.json')
            if os.path.exists(alerts_file):
                with open(alerts_file, 'r') as f:
                    alerts = json.load(f)
                # Count alerts from last 7 days
                week_ago = datetime.now() - timedelta(days=7)
                stats['recent_alerts'] = sum(
                    1 for alert in alerts 
                    if datetime.fromisoformat(alert['timestamp'].replace('Z', '+00:00')) > week_ago
                )
            
            return jsonify(stats)
            
        except Exception as e:
            logger.error(f"Error getting stats: {str(e)}")
            return jsonify({'error': 'Failed to load statistics'}), 500
    
    @app.route('/api/domains')
    def get_domains():
        """Get domains with pagination and filtering"""
        try:
            page = int(request.args.get('page', 1))
            per_page = int(request.args.get('per_page', 10))
            domain_type = request.args.get('type', 'all')
            search = request.args.get('search', '')
            
            results_files = [f for f in os.listdir(RESULTS_DIR) 
                           if f.startswith('monitoring_results_') and f.endswith('.csv')]
            
            if not results_files:
                return jsonify({'domains': [], 'total': 0, 'pages': 0})
            
            latest_file = max(results_files)
            df = pd.read_csv(os.path.join(RESULTS_DIR, latest_file))
            
            # Apply search filter
            if search:
                df = df[df['domain'].str.contains(search, case=False, na=False)]
            
            # Apply type filter
            if domain_type == 'phishing' and 'is_phishing' in df.columns:
                df = df[df['is_phishing'] == True]
            elif domain_type == 'suspected':
                monitoring_file = os.path.join(DATA_DIR, 'monitored_domains.json')
                if os.path.exists(monitoring_file):
                    with open(monitoring_file, 'r') as f:
                        monitored_domains = list(json.load(f).keys())
                    df = df[df['domain'].isin(monitored_domains)]
            
            total = len(df)
            pages = (total + per_page - 1) // per_page
            
            # Paginate
            start = (page - 1) * per_page
            end = start + per_page
            paginated_df = df.iloc[start:end]
            
            domains_data = []
            for _, row in paginated_df.iterrows():
                domain_data = {
                    'domain': row.get('domain', ''),
                    'status': 'Phishing' if row.get('is_phishing', False) else 'Legitimate',
                    'probability': float(row.get('probability', 0)),
                    'last_checked': row.get('timestamp', ''),
                    'status_code': row.get('status_code', ''),
                    'confidence': 'High' if row.get('probability', 0) > 0.8 else 
                                 'Medium' if row.get('probability', 0) > 0.6 else 'Low'
                }
                domains_data.append(domain_data)
            
            return jsonify({
                'domains': domains_data,
                'total': total,
                'pages': pages,
                'page': page
            })
            
        except Exception as e:
            logger.error(f"Error getting domains: {str(e)}")
            return jsonify({'error': 'Failed to load domains'}), 500
    
    @app.route('/api/alerts')
    def get_alerts():
        """Get alerts with pagination"""
        try:
            alerts_file = os.path.join(RESULTS_DIR, 'alerts.json')
            if not os.path.exists(alerts_file):
                return jsonify({'alerts': [], 'total': 0, 'pages': 0})
            
            with open(alerts_file, 'r') as f:
                alerts = json.load(f)
            
            # Sort by timestamp descending
            alerts.sort(key=lambda x: x['timestamp'], reverse=True)
            
            # Get pagination parameters
            page = int(request.args.get('page', 1))
            per_page = int(request.args.get('per_page', 10))
            
            total = len(alerts)
            pages = (total + per_page - 1) // per_page
            
            # Paginate
            start = (page - 1) * per_page
            end = start + per_page
            paginated_alerts = alerts[start:end]
            
            return jsonify({
                'alerts': paginated_alerts,
                'total': total,
                'pages': pages,
                'page': page
            })
            
        except Exception as e:
            logger.error(f"Error getting alerts: {str(e)}")
            return jsonify({'error': 'Failed to load alerts'}), 500
    
    @app.route('/api/check_domain', methods=['POST'])
    def check_domain():
        """Check a single domain"""
        try:
            data = request.get_json()
            domain = data.get('domain', '').strip()
            
            if not domain:
                return jsonify({'error': 'Domain is required'}), 400
            
            if predictor is None:
                return jsonify({'error': 'Prediction system not available'}), 503
            
            # Ensure domain has protocol
            if not domain.startswith(('http://', 'https://')):
                domain = f"http://{domain}"
            
            prediction, probability, features, confidence, risk_assessment = predictor.predict(domain)
            
            result = {
                'domain': domain,
                'prediction': 'phishing' if prediction == 1 else 'legitimate',
                'probability': float(probability),
                'confidence': confidence,
                'risk_assessment': risk_assessment,
                'timestamp': datetime.now().isoformat(),
                'features': {
                    'is_idn': features.get('is_idn', False),
                    'domain_age_days': features.get('domain_age_days', -1),
                    'has_login_form': features.get('has_login_form', False),
                    'ssl_present': features.get('ssl_present', False)
                }
            }
            
            # Add to monitoring if high risk
            if probability > 0.7 and prediction == 1:
                domain_name = domain.replace('http://', '').replace('https://', '').split('/')[0]
                if monitor:
                    monitor.add_domain_to_monitoring(domain_name, "manual_check_high_risk")
            
            return jsonify(result)
            
        except Exception as e:
            logger.error(f"Error checking domain: {str(e)}")
            return jsonify({'error': f'Failed to check domain: {str(e)}'}), 500
    
    @app.route('/api/monitor_domain', methods=['POST'])
    def monitor_domain():
        """Add domain to monitoring"""
        try:
            data = request.get_json()
            domain = data.get('domain', '').strip()
            reason = data.get('reason', 'manual_addition')
            
            if not domain:
                return jsonify({'error': 'Domain is required'}), 400
            
            if monitor is None:
                return jsonify({'error': 'Monitoring system not available'}), 503
            
            # Clean domain
            clean_domain = domain.replace('http://', '').replace('https://', '').split('/')[0]
            
            success = monitor.add_domain_to_monitoring(clean_domain, reason, "dashboard")
            
            if success:
                return jsonify({'message': f'Domain {clean_domain} added to monitoring'})
            else:
                return jsonify({'message': f'Domain {clean_domain} is already being monitored'})
                
        except Exception as e:
            logger.error(f"Error adding domain to monitoring: {str(e)}")
            return jsonify({'error': f'Failed to add domain to monitoring: {str(e)}'}), 500
    
    @app.route('/api/reports/daily')
    def get_daily_report():
        """Generate daily report"""
        try:
            # Load recent data
            results_files = [f for f in os.listdir(RESULTS_DIR) 
                           if f.startswith('monitoring_results_') and f.endswith('.csv')]
            
            if not results_files:
                return jsonify({'error': 'No data available for report'}), 404
            
            latest_file = max(results_files)
            df = pd.read_csv(os.path.join(RESULTS_DIR, latest_file))
            
            # Calculate statistics
            total_domains = len(df)
            phishing_domains = len(df[df['is_phishing'] == True]) if 'is_phishing' in df.columns else 0
            legitimate_domains = total_domains - phishing_domains
            
            # Risk distribution
            if 'probability' in df.columns:
                high_risk = len(df[(df['probability'] > 0.8) & (df['is_phishing'] == True)])
                medium_risk = len(df[(df['probability'] > 0.6) & (df['probability'] <= 0.8) & (df['is_phishing'] == True)])
                low_risk = len(df[(df['probability'] > 0.4) & (df['probability'] <= 0.6) & (df['is_phishing'] == True)])
            else:
                high_risk = medium_risk = low_risk = 0
            
            report = {
                'report_type': 'daily',
                'generated_at': datetime.now().isoformat(),
                'summary': {
                    'total_domains_analyzed': total_domains,
                    'phishing_domains_detected': phishing_domains,
                    'legitimate_domains': legitimate_domains,
                    'detection_rate': (phishing_domains / total_domains * 100) if total_domains > 0 else 0
                },
                'risk_distribution': {
                    'high_risk': high_risk,
                    'medium_risk': medium_risk,
                    'low_risk': low_risk
                },
                'time_period': '24 hours'
            }
            
            return jsonify(report)
            
        except Exception as e:
            logger.error(f"Error generating daily report: {str(e)}")
            return jsonify({'error': 'Failed to generate report'}), 500
    
    @app.route('/api/export/domains')
    def export_domains():
        """Export domains data"""
        try:
            format_type = request.args.get('format', 'csv')
            
            results_files = [f for f in os.listdir(RESULTS_DIR) 
                           if f.startswith('monitoring_results_') and f.endswith('.csv')]
            
            if not results_files:
                return jsonify({'error': 'No data available for export'}), 404
            
            latest_file = max(results_files)
            df = pd.read_csv(os.path.join(RESULTS_DIR, latest_file))
            
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            
            if format_type == 'csv':
                export_path = os.path.join(RESULTS_DIR, f'domains_export_{timestamp}.csv')
                df.to_csv(export_path, index=False)
                return send_file(export_path, as_attachment=True, 
                               download_name=f'domains_export_{timestamp}.csv')
            
            elif format_type == 'json':
                export_path = os.path.join(RESULTS_DIR, f'domains_export_{timestamp}.json')
                df.to_json(export_path, orient='records', indent=2)
                return send_file(export_path, as_attachment=True,
                               download_name=f'domains_export_{timestamp}.json')
            
            else:
                return jsonify({'error': 'Unsupported export format'}), 400
                
        except Exception as e:
            logger.error(f"Error exporting domains: {str(e)}")
            return jsonify({'error': 'Failed to export data'}), 500
    
    @app.route('/api/system/health')
    def system_health():
        """Check system health"""
        try:
            health_status = {
                'status': 'healthy',
                'timestamp': datetime.now().isoformat(),
                'components': {
                    'predictor': predictor is not None,
                    'monitor': monitor is not None,
                    'database': os.path.exists(DATA_DIR),
                    'results_dir': os.path.exists(RESULTS_DIR)
                },
                'disk_usage': {
                    'data_dir': get_directory_size(DATA_DIR),
                    'results_dir': get_directory_size(RESULTS_DIR)
                }
            }
            
            # Check if any critical component is down
            if not all(health_status['components'].values()):
                health_status['status'] = 'degraded'
            
            return jsonify(health_status)
            
        except Exception as e:
            logger.error(f"Error checking system health: {str(e)}")
            return jsonify({'status': 'unhealthy', 'error': str(e)}), 500
    
    def get_directory_size(directory):
        """Get directory size in MB"""
        try:
            total_size = 0
            for dirpath, dirnames, filenames in os.walk(directory):
                for f in filenames:
                    fp = os.path.join(dirpath, f)
                    total_size += os.path.getsize(fp)
            return round(total_size / (1024 * 1024), 2)  # MB
        except:
            return 0
    
    return app