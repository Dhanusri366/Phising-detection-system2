from flask import Flask, render_template, jsonify, request, send_file
import pandas as pd
import json
import os
from datetime import datetime, timedelta
import logging
from config import RESULTS_DIR, DATA_DIR

def create_app():
    app = Flask(__name__)
    app.config['SECRET_KEY'] = 'your-secret-key-here'  # Change in production
    
    logger = logging.getLogger(__name__)
    
    @app.route('/')
    def index():
        return render_template('index.html')
    
    @app.route('/dashboard')
    def dashboard():
        return render_template('dashboard.html')
    
    @app.route('/domains')
    def domains():
        return render_template('domains.html')
    
    @app.route('/alerts')
    def alerts():
        return render_template('alerts.html')
    
    @app.route('/api/stats')
    def get_stats():
        try:
            # Load recent results
            results_files = [f for f in os.listdir(RESULTS_DIR) if f.startswith('monitoring_results_') and f.endswith('.csv')]
            stats = {
                'total_domains': 0,
                'phishing_domains': 0,
                'suspected_domains': 0,
                'last_updated': None,
                'recent_alerts': 0
            }
            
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
        try:
            page = int(request.args.get('page', 1))
            per_page = int(request.args.get('per_page', 10))
            domain_type = request.args.get('type', 'all')  # all, phishing, suspected
            
            results_files = [f for f in os.listdir(RESULTS_DIR) if f.startswith('monitoring_results_') and f.endswith('.csv')]
            
            if not results_files:
                return jsonify({'domains': [], 'total': 0, 'pages': 0})
            
            latest_file = max(results_files)
            df = pd.read_csv(os.path.join(RESULTS_DIR, latest_file))
            
            # Filter by type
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
                    'probability': row.get('probability', 0),
                    'last_checked': row.get('timestamp', ''),
                    'status_code': row.get('status_code', '')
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
        try:
            alerts_file = os.path.join(RESULTS_DIR, 'alerts.json')
            if not os.path.exists(alerts_file):
                return jsonify({'alerts': [], 'total': 0})
            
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
        try:
            data = request.get_json()
            domain = data.get('domain', '').strip()
            
            if not domain:
                return jsonify({'error': 'Domain is required'}), 400
            
            # Import here to avoid circular imports
            from src.ml_model.predictor import Predictor
            
            predictor = Predictor()
            prediction, probability, features = predictor.predict(f"http://{domain}")
            
            result = {
                'domain': domain,
                'prediction': 'phishing' if prediction == 1 else 'legitimate',
                'probability': probability,
                'timestamp': datetime.now().isoformat()
            }
            
            # Save to recent checks
            checks_file = os.path.join(RESULTS_DIR, 'recent_checks.json')
            recent_checks = []
            
            if os.path.exists(checks_file):
                with open(checks_file, 'r') as f:
                    recent_checks = json.load(f)
            
            recent_checks.append(result)
            # Keep only last 100 checks
            recent_checks = recent_checks[-100:]
            
            with open(checks_file, 'w') as f:
                json.dump(recent_checks, f, indent=2)
            
            return jsonify(result)
            
        except Exception as e:
            logger.error(f"Error checking domain: {str(e)}")
            return jsonify({'error': f'Failed to check domain: {str(e)}'}), 500
    
    @app.route('/api/reports')
    def get_reports():
        try:
            report_type = request.args.get('type', 'daily')
            
            if report_type == 'daily':
                # Generate daily report
                results_files = [f for f in os.listdir(RESULTS_DIR) if f.startswith('monitoring_results_') and f.endswith('.csv')]
                
                if not results_files:
                    return jsonify({'error': 'No data available for report'}), 404
                
                latest_file = max(results_files)
                df = pd.read_csv(os.path.join(RESULTS_DIR, latest_file))
                
                report = {
                    'total_domains': len(df),
                    'phishing_domains': len(df[df['is_phishing'] == True]) if 'is_phishing' in df.columns else 0,
                    'generated_at': datetime.now().isoformat(),
                    'time_period': 'daily'
                }
                
                return jsonify(report)
                
            else:
                return jsonify({'error': 'Unsupported report type'}), 400
                
        except Exception as e:
            logger.error(f"Error generating report: {str(e)}")
            return jsonify({'error': 'Failed to generate report'}), 500
    
    @app.route('/api/export')
    def export_data():
        try:
            export_type = request.args.get('type', 'domains')
            format_type = request.args.get('format', 'csv')
            
            if export_type == 'domains':
                results_files = [f for f in os.listdir(RESULTS_DIR) if f.startswith('monitoring_results_') and f.endswith('.csv')]
                
                if not results_files:
                    return jsonify({'error': 'No data available for export'}), 404
                
                latest_file = max(results_files)
                df = pd.read_csv(os.path.join(RESULTS_DIR, latest_file))
                
                if format_type == 'csv':
                    export_path = os.path.join(RESULTS_DIR, 'export_domains.csv')
                    df.to_csv(export_path, index=False)
                    return send_file(export_path, as_attachment=True)
                
                elif format_type == 'json':
                    export_path = os.path.join(RESULTS_DIR, 'export_domains.json')
                    df.to_json(export_path, orient='records', indent=2)
                    return send_file(export_path, as_attachment=True)
                
                else:
                    return jsonify({'error': 'Unsupported export format'}), 400
                    
            else:
                return jsonify({'error': 'Unsupported export type'}), 400
                
        except Exception as e:
            logger.error(f"Error exporting data: {str(e)}")
            return jsonify({'error': 'Failed to export data'}), 500
    
    return app