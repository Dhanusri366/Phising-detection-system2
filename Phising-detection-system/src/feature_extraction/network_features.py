import socket
import whois
from datetime import datetime
import logging
import re
from config import FEATURE_SET

class NetworkFeatureExtractor:
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        
        # High-risk countries (based on phishing statistics)
        self.high_risk_countries = [
            'RU', 'CN', 'UA', 'BR', 'IN', 'VN', 'NG', 'TR', 'RO', 'ID'
        ]
        
        # High-risk ASNs (would be populated from threat intelligence)
        self.high_risk_asns = [
            'AS12345', 'AS67890'  # Example ASNs
        ]
    
    def extract_features(self, domain, whois_info, ssl_info, dns_info):
        """Extract network-based features"""
        features = {}
        
        try:
            # WHOIS-based features
            features['domain_age_days'] = whois_info.get('domain_age_days', -1)
            features['is_whois_protected'] = int(whois_info.get('is_whois_protected', False))
            features['days_until_expiry'] = whois_info.get('days_until_expiry', -1)
            
            # SSL/TLS features
            features['ssl_present'] = int(ssl_info.get('ssl_present', False))
            features['ssl_cert_valid'] = int(ssl_info.get('is_cert_valid', False))
            features['ssl_cert_days_left'] = ssl_info.get('days_until_expiry', -1)
            features['has_ssl_issues'] = int(len(ssl_info.get('has_ssl_issues', [])) > 0)
            
            # DNS-based features
            features['has_dns_records'] = int(len(dns_info) > 0)
            features['ip_reputation'] = self.estimate_ip_reputation(dns_info.get('ip_address'))
            features['asn_reputation'] = self.estimate_asn_reputation(dns_info.get('ip_address'))
            features['country_risk_score'] = self.get_country_risk_score(whois_info.get('country'))
            
            # Domain registration patterns
            features['is_recently_registered'] = int(features['domain_age_days'] < 30)
            features['is_nearly_expired'] = int(0 < features['days_until_expiry'] < 30)
            features['has_privacy_protection'] = features['is_whois_protected']
            
            # IP address analysis
            ip_address = dns_info.get('ip_address')
            if ip_address:
                features['ip_class'] = self.get_ip_class(ip_address)
                features['is_private_ip'] = int(self.is_private_ip(ip_address))
                features['is_cloud_hosted'] = int(self.is_cloud_hosted(ip_address))
            else:
                features['ip_class'] = 'unknown'
                features['is_private_ip'] = 0
                features['is_cloud_hosted'] = 0
            
            # Registrar analysis
            registrar = whois_info.get('registrar', '').lower()
            features['is_suspicious_registrar'] = self.is_suspicious_registrar(registrar)
            
        except Exception as e:
            self.logger.error(f"Error extracting network features for {domain}: {str(e)}")
            # Set default values for all features
            for feature in self.get_feature_names():
                features[feature] = 0
        
        return features
    
    def estimate_ip_reputation(self, ip_address):
        """Estimate IP reputation (simplified version)"""
        if not ip_address:
            return 0.5  # Neutral
            
        try:
            # This is a simplified reputation estimation
            # In a real system, this would query threat intelligence feeds
            
            # Check if IP is in suspicious ranges
            if self.is_suspicious_ip_range(ip_address):
                return 0.9  # High risk
            
            # Check if IP is from cloud providers (often used by attackers)
            if self.is_cloud_ip(ip_address):
                return 0.7  # Medium risk
                
            return 0.3  # Low risk
            
        except:
            return 0.5  # Neutral
    
    def estimate_asn_reputation(self, ip_address):
        """Estimate ASN reputation (simplified version)"""
        if not ip_address:
            return 0.5
            
        # In a real implementation, this would lookup ASN information
        # and check against known malicious ASNs
        return 0.3  # Placeholder
    
    def get_country_risk_score(self, country_code):
        """Get country risk score based on phishing statistics"""
        if not country_code:
            return 0.5
            
        if country_code.upper() in self.high_risk_countries:
            return 0.8  # High risk
        else:
            return 0.2  # Low risk
    
    def get_ip_class(self, ip_address):
        """Get IP address class"""
        try:
            first_octet = int(ip_address.split('.')[0])
            if 1 <= first_octet <= 126:
                return 'A'
            elif 128 <= first_octet <= 191:
                return 'B'
            elif 192 <= first_octet <= 223:
                return 'C'
            elif 224 <= first_octet <= 239:
                return 'D'
            elif 240 <= first_octet <= 255:
                return 'E'
            else:
                return 'unknown'
        except:
            return 'unknown'
    
    def is_private_ip(self, ip_address):
        """Check if IP is in private range"""
        private_ranges = [
            ('10.0.0.0', '10.255.255.255'),
            ('172.16.0.0', '172.31.255.255'),
            ('192.168.0.0', '192.168.255.255')
        ]
        
        try:
            ip_num = self.ip_to_int(ip_address)
            for start, end in private_ranges:
                if self.ip_to_int(start) <= ip_num <= self.ip_to_int(end):
                    return True
            return False
        except:
            return False
    
    def is_cloud_hosted(self, ip_address):
        """Check if IP belongs to cloud provider"""
        cloud_ranges = [
            # AWS
            ('3.0.0.0', '3.255.255.255'),
            ('52.0.0.0', '52.95.255.255'),
            # Google Cloud
            ('8.34.0.0', '8.35.255.255'),
            ('34.0.0.0', '34.255.255.255'),
            # Azure
            ('13.64.0.0', '13.107.255.255'),
            ('40.112.0.0', '40.127.255.255')
        ]
        
        try:
            ip_num = self.ip_to_int(ip_address)
            for start, end in cloud_ranges:
                if self.ip_to_int(start) <= ip_num <= self.ip_to_int(end):
                    return True
            return False
        except:
            return False
    
    def is_suspicious_ip_range(self, ip_address):
        """Check if IP is in known suspicious ranges"""
        # This would be populated from threat intelligence
        suspicious_ranges = [
            # Example suspicious ranges
        ]
        
        try:
            ip_num = self.ip_to_int(ip_address)
            for start, end in suspicious_ranges:
                if self.ip_to_int(start) <= ip_num <= self.ip_to_int(end):
                    return True
            return False
        except:
            return False
    
    def is_suspicious_registrar(self, registrar):
        """Check if registrar is known for abusive registrations"""
        suspicious_registrars = [
            'namecheap', 'godaddy', 'enom', 'tucows', 'pdr'
        ]
        
        if not registrar:
            return 0
            
        return int(any(susp_reg in registrar for susp_reg in suspicious_registrars))
    
    def ip_to_int(self, ip_address):
        """Convert IP address to integer"""
        octets = ip_address.split('.')
        return (int(octets[0]) << 24) + (int(octets[1]) << 16) + (int(octets[2]) << 8) + int(octets[3])
    
    def is_cloud_ip(self, ip_address):
        """Check if IP belongs to cloud provider"""
        cloud_providers = [
            'amazonaws.com', 'cloudfront.net', 'googleusercontent.com',
            'azure.com', 'microsoft.com', 'digitalocean.com', 'linode.com'
        ]
        
        try:
            # This would typically require reverse DNS lookup
            # For now, we'll use a simplified check
            return 0
        except:
            return 0
    
    def get_feature_names(self):
        """Get list of all network feature names"""
        return [f for f in FEATURE_SET if f.startswith(('domain_age', 'is_whois', 'ssl_', 'has_dns', 'ip_', 'asn_', 'country_'))]