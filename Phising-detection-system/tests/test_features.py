"""
Unit tests for feature extraction modules
"""

import pytest
import pandas as pd
import numpy as np
from unittest.mock import Mock, patch
import sys
import os

# Add src to path
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from src.feature_extraction.url_features import URLFeatureExtractor
from src.feature_extraction.content_features import ContentFeatureExtractor
from src.feature_extraction.network_features import NetworkFeatureExtractor


class TestURLFeatureExtractor:
    """Test URL feature extraction"""
    
    def setup_method(self):
        """Setup before each test"""
        self.extractor = URLFeatureExtractor()
    
    def test_extract_features_basic_url(self):
        """Test feature extraction for basic URL"""
        url = "https://www.example.com/path/to/page"
        features = self.extractor.extract_features(url)
        
        assert features['url_length'] > 0
        assert features['num_dots'] == 2
        assert features['domain_length'] == len('example.com')
        assert features['uses_https'] == 1
        assert features['uses_http'] == 0
        assert features['is_idn'] == 0
    
    def test_extract_features_phishing_url(self):
        """Test feature extraction for suspicious URL"""
        url = "http://login-verify-account.secure-banking.com"
        features = self.extractor.extract_features(url)
        
        assert features['has_phishing_keywords'] == 1
        assert features['phishing_keyword_count'] > 0
        assert features['uses_https'] == 0
        assert features['uses_http'] == 1
    
    def test_extract_features_idn(self):
        """Test feature extraction for IDN domain"""
        url = "http://xn--example-8g6b.com"  # Punycode domain
        features = self.extractor.extract_features(url)
        
        assert features['is_idn'] == 1
    
    def test_extract_features_suspicious_tld(self):
        """Test feature extraction for suspicious TLD"""
        url = "http://example.tk"
        features = self.extractor.extract_features(url)
        
        assert features['is_suspicious_tld'] == 1
    
    def test_calculate_entropy(self):
        """Test entropy calculation"""
        # High entropy string
        high_entropy = "abc123def456"
        entropy_high = self.extractor.calculate_entropy(high_entropy)
        
        # Low entropy string
        low_entropy = "aaaaaa"
        entropy_low = self.extractor.calculate_entropy(low_entropy)
        
        assert entropy_high > entropy_low
        assert entropy_low >= 0
    
    def test_count_phishing_keywords(self):
        """Test phishing keyword counting"""
        url = "https://secure-login-verify-account.banking.com"
        count = self.extractor.count_phishing_keywords(url.lower())
        
        assert count >= 3  # secure, login, verify, account, banking
    
    def test_check_obfuscation(self):
        """Test URL obfuscation detection"""
        # Obfuscated URL
        obfuscated_url = "http://example.com@malicious.com"
        assert self.extractor.check_obfuscation(obfuscated_url) == True
        
        # Normal URL
        normal_url = "http://example.com"
        assert self.extractor.check_obfuscation(normal_url) == False
    
    def test_extract_features_error_handling(self):
        """Test error handling in feature extraction"""
        # Empty URL
        features = self.extractor.extract_features("")
        assert all(value == 0 for value in features.values())
        
        # Invalid URL
        features = self.extractor.extract_features("not a valid url")
        assert all(value == 0 for value in features.values())


class TestContentFeatureExtractor:
    """Test content feature extraction"""
    
    def setup_method(self):
        """Setup before each test"""
        self.extractor = ContentFeatureExtractor()
    
    def test_extract_features_basic_html(self):
        """Test feature extraction for basic HTML"""
        html_content = """
        <html>
        <head><title>Test Page</title></head>
        <body>
            <h1>Welcome</h1>
            <img src="logo.png" alt="Logo">
            <form action="/login">
                <input type="text" name="username">
                <input type="password" name="password">
                <input type="submit" value="Login">
            </form>
            <a href="http://external.com">External Link</a>
            <a href="/internal">Internal Link</a>
        </body>
        </html>
        """
        
        url = "http://example.com"
        features = self.extractor.extract_features(html_content, url)
        
        assert features['has_title'] == 1
        assert features['has_login_form'] == 1
        assert features['has_password_field'] == 1
        assert features['num_images'] == 1
        assert features['num_forms'] == 1
        assert features['external_links_ratio'] > 0
    
    def test_extract_features_empty_content(self):
        """Test feature extraction for empty content"""
        features = self.extractor.extract_features(None, "http://example.com")
        
        # All features should be 0 for empty content
        assert all(value == 0 for value in features.values())
    
    def test_detect_login_forms(self):
        """Test login form detection"""
        # Login form
        login_form_html = """
        <form>
            <input type="text" name="login">
            <input type="password" name="pass">
        </form>
        """
        
        # Non-login form
        non_login_form_html = """
        <form>
            <input type="text" name="search">
            <input type="submit" value="Search">
        </form>
        """
        
        assert self.extractor.detect_login_forms([Mock(get=lambda x: login_form_html)]) == 1
        assert self.extractor.detect_login_forms([Mock(get=lambda x: non_login_form_html)]) == 0
    
    def test_detect_password_fields(self):
        """Test password field detection"""
        # Form with password
        form_with_password = Mock()
        form_with_password.find_all.return_value = [Mock(get=lambda x, y: 'password')]
        
        # Form without password
        form_without_password = Mock()
        form_without_password.find_all.return_value = []
        
        assert self.extractor.detect_password_fields([form_with_password]) == 1
        assert self.extractor.detect_password_fields([form_without_password]) == 0
    
    def test_calculate_external_links_ratio(self):
        """Test external links ratio calculation"""
        links = [
            Mock(get=lambda x: 'http://external.com'),
            Mock(get=lambda x: '/internal'),
            Mock(get=lambda x: 'http://anotherexternal.com')
        ]
        
        ratio = self.extractor.calculate_external_links_ratio(links, 'http://example.com')
        assert ratio == 2/3  # 2 external out of 3 total links
    
    def test_calculate_keyword_density(self):
        """Test phishing keyword density calculation"""
        text = "Please login to your account to verify your security credentials and update your password."
        density = self.extractor.calculate_keyword_density(text)
        
        assert density > 0
        assert density <= 1
    
    def test_detect_redirect_meta(self):
        """Test meta redirect detection"""
        # Redirect meta tag
        redirect_meta = Mock(get=lambda x: 'refresh', get=lambda x, y: '5;url=http://malicious.com')
        
        # Normal meta tag
        normal_meta = Mock(get=lambda x: 'description', get=lambda x, y: 'Page description')
        
        assert self.extractor.detect_redirect_meta([redirect_meta]) == 1
        assert self.extractor.detect_redirect_meta([normal_meta]) == 0


class TestNetworkFeatureExtractor:
    """Test network feature extraction"""
    
    def setup_method(self):
        """Setup before each test"""
        self.extractor = NetworkFeatureExtractor()
    
    def test_extract_features_basic(self):
        """Test basic network feature extraction"""
        domain = "example.com"
        whois_info = {
            'domain_age_days': 100,
            'is_whois_protected': False,
            'days_until_expiry': 200
        }
        ssl_info = {
            'ssl_present': True,
            'is_cert_valid': True,
            'days_until_expiry': 30,
            'has_ssl_issues': []
        }
        dns_info = {
            'ip_address': '192.168.1.1'
        }
        
        features = self.extractor.extract_features(domain, whois_info, ssl_info, dns_info)
        
        assert features['domain_age_days'] == 100
        assert features['is_whois_protected'] == 0
        assert features['ssl_present'] == 1
        assert features['ssl_cert_valid'] == 1
        assert features['has_dns_records'] == 1
    
    def test_estimate_ip_reputation(self):
        """Test IP reputation estimation"""
        # Private IP
        private_ip = '192.168.1.1'
        reputation = self.extractor.estimate_ip_reputation(private_ip)
        assert reputation == 0.5  # Neutral for private IP
        
        # Cloud IP (simulated)
        with patch.object(self.extractor, 'is_cloud_ip', return_value=True):
            reputation = self.extractor.estimate_ip_reputation('8.8.8.8')
            assert reputation == 0.7  # Medium risk for cloud IP
        
        # Suspicious IP (simulated)
        with patch.object(self.extractor, 'is_suspicious_ip_range', return_value=True):
            reputation = self.extractor.estimate_ip_reputation('1.2.3.4')
            assert reputation == 0.9  # High risk for suspicious IP
    
    def test_get_country_risk_score(self):
        """Test country risk score calculation"""
        # High risk country
        high_risk_score = self.extractor.get_country_risk_score('RU')
        assert high_risk_score == 0.8
        
        # Low risk country
        low_risk_score = self.extractor.get_country_risk_score('US')
        assert low_risk_score == 0.2
        
        # Unknown country
        unknown_score = self.extractor.get_country_risk_score(None)
        assert unknown_score == 0.5
    
    def test_is_private_ip(self):
        """Test private IP detection"""
        # Private IPs
        assert self.extractor.is_private_ip('10.0.0.1') == True
        assert self.extractor.is_private_ip('192.168.1.1') == True
        assert self.extractor.is_private_ip('172.16.0.1') == True
        
        # Public IPs
        assert self.extractor.is_private_ip('8.8.8.8') == False
        assert self.extractor.is_private_ip('1.2.3.4') == False
    
    def test_is_cloud_hosted(self):
        """Test cloud hosting detection"""
        # AWS IP range
        assert self.extractor.is_cloud_hosted('3.5.140.1') == True
        
        # Google Cloud IP range
        assert self.extractor.is_cloud_hosted('8.34.1.1') == True
        
        # Non-cloud IP
        assert self.extractor.is_cloud_hosted('192.168.1.1') == False
    
    def test_ip_to_int(self):
        """Test IP to integer conversion"""
        ip_int = self.extractor.ip_to_int('192.168.1.1')
        assert ip_int == 3232235777
        
        # Test with another IP
        ip_int = self.extractor.ip_to_int('10.0.0.1')
        assert ip_int == 167772161
    
    def test_get_ip_class(self):
        """Test IP class detection"""
        assert self.extractor.get_ip_class('10.0.0.1') == 'A'
        assert self.extractor.get_ip_class('172.16.0.1') == 'B'
        assert self.extractor.get_ip_class('192.168.1.1') == 'C'
        assert self.extractor.get_ip_class('224.0.0.1') == 'D'
        assert self.extractor.get_ip_class('240.0.0.1') == 'E'
        assert self.extractor.get_ip_class('invalid') == 'unknown'


def test_feature_integration():
    """Test integration of all feature extractors"""
    # Create extractors
    url_extractor = URLFeatureExtractor()
    content_extractor = ContentFeatureExtractor()
    network_extractor = NetworkFeatureExtractor()
    
    # Test URL
    test_url = "https://secure-login-banking.example.com/login"
    
    # Extract URL features
    url_features = url_extractor.extract_features(test_url)
    assert isinstance(url_features, dict)
    assert len(url_features) > 0
    
    # Extract content features (with mock HTML)
    html_content = """
    <html>
    <form>
        <input type="text" name="username">
        <input type="password" name="password">
    </form>
    </html>
    """
    content_features = content_extractor.extract_features(html_content, test_url)
    assert isinstance(content_features, dict)
    assert len(content_features) > 0
    
    # Extract network features (with mock data)
    whois_info = {'domain_age_days': 50, 'is_whois_protected': True, 'days_until_expiry': 365}
    ssl_info = {'ssl_present': True, 'is_cert_valid': True, 'days_until_expiry': 60, 'has_ssl_issues': []}
    dns_info = {'ip_address': '192.168.1.1'}
    
    network_features = network_extractor.extract_features(test_url, whois_info, ssl_info, dns_info)
    assert isinstance(network_features, dict)
    assert len(network_features) > 0
    
    # Verify we have features from all categories
    assert any('url_' in key for key in url_features.keys())
    assert any('has_' in key for key in content_features.keys())
    assert any('domain_age' in key for key in network_features.keys())


if __name__ == '__main__':
    pytest.main([__file__, '-v'])