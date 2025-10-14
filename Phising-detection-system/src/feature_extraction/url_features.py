import tldextract
import re
import math
from urllib.parse import urlparse, urljoin
import idna
import logging
from config import FEATURE_SET

class URLFeatureExtractor:
    def __init__(self):
        self.tld_extract = tldextract.TLDExtract(cache_file=False)
        self.logger = logging.getLogger(__name__)
        
        # Common phishing keywords
        self.phishing_keywords = [
            'login', 'verify', 'secure', 'account', 'banking', 'update',
            'confirm', 'authenticate', 'validation', 'signin', 'password',
            'credential', 'security', 'online', 'webscr', 'phish', 'fraud'
        ]
        
        # Common TLDs associated with phishing
        self.suspicious_tlds = [
            'tk', 'ml', 'ga', 'cf', 'xyz', 'top', 'club', 'site', 'online',
            'work', 'tech', 'space', 'website', 'icu', 'info', 'biz'
        ]
    
    def extract_features(self, url):
        """Extract all URL-based features"""
        features = {}
        
        try:
            # Basic URL features
            features['url_length'] = len(url)
            features['num_dots'] = url.count('.')
            features['num_hyphens'] = url.count('-')
            features['num_slashes'] = url.count('/')
            features['num_underscores'] = url.count('_')
            features['num_question_marks'] = url.count('?')
            features['num_equal_signs'] = url.count('=')
            features['num_dollar_signs'] = url.count('$')
            features['num_exclamation_marks'] = url.count('!')
            features['num_hashtags'] = url.count('#')
            features['num_percent_signs'] = url.count('%')
            features['num_ampersands'] = url.count('&')
            features['num_at_signs'] = url.count('@')
            features['num_commas'] = url.count(',')
            features['num_semicolons'] = url.count(';')
            features['num_colons'] = url.count(':')
            features['num_plus_signs'] = url.count('+')
            features['num_tildes'] = url.count('~')
            features['num_asterisks'] = url.count('*')
            features['num_parentheses'] = url.count('(') + url.count(')')
            features['num_brackets'] = url.count('[') + url.count(']')
            features['num_braces'] = url.count('{') + url.count('}')
            
            # Domain features
            extracted = self.tld_extract(url)
            domain = f"{extracted.domain}.{extracted.suffix}"
            features['domain_length'] = len(domain)
            features['num_hyphens_in_domain'] = domain.count('-')
            features['has_special_chars_in_domain'] = int(bool(re.search(r'[^a-zA-Z0-9.-]', domain)))
            features['has_digits_in_domain'] = int(bool(re.search(r'\d', domain)))
            
            # TLD features
            features['tld'] = extracted.suffix
            features['is_suspicious_tld'] = int(extracted.suffix in self.suspicious_tlds)
            features['tld_length'] = len(extracted.suffix)
            
            # Subdomain features
            subdomains = extracted.subdomain.split('.') if extracted.subdomain else []
            features['num_subdomains'] = len(subdomains)
            if subdomains:
                features['avg_subdomain_length'] = sum(len(sd) for sd in subdomains) / len(subdomains)
                features['max_subdomain_length'] = max(len(sd) for sd in subdomains)
                features['min_subdomain_length'] = min(len(sd) for sd in subdomains)
                features['has_hyphen_in_subdomain'] = int(any('-' in sd for sd in subdomains))
                features['has_digits_in_subdomain'] = int(any(re.search(r'\d', sd) for sd in subdomains))
            else:
                features['avg_subdomain_length'] = 0
                features['max_subdomain_length'] = 0
                features['min_subdomain_length'] = 0
                features['has_hyphen_in_subdomain'] = 0
                features['has_digits_in_subdomain'] = 0
            
            # Path features
            parsed_url = urlparse(url)
            features['path_length'] = len(parsed_url.path)
            features['has_query'] = int(bool(parsed_url.query))
            features['has_fragment'] = int(bool(parsed_url.fragment))
            features['has_anchor'] = int('#' in url)
            features['query_length'] = len(parsed_url.query)
            features['fragment_length'] = len(parsed_url.fragment)
            
            # Entropy features
            features['entropy_url'] = self.calculate_entropy(url)
            features['entropy_domain'] = self.calculate_entropy(domain)
            features['entropy_path'] = self.calculate_entropy(parsed_url.path)
            
            # IDN feature
            features['is_idn'] = self.is_idn_domain(domain)
            
            # Keyword analysis
            features['phishing_keyword_count'] = self.count_phishing_keywords(url.lower())
            features['has_phishing_keywords'] = int(features['phishing_keyword_count'] > 0)
            
            # Protocol features
            features['uses_https'] = int(url.startswith('https://'))
            features['uses_http'] = int(url.startswith('http://'))
            
            # URL structure anomalies
            features['has_ip_address'] = int(bool(re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', url)))
            features['has_port_number'] = int(':' in parsed_url.netloc and parsed_url.port is not None)
            features['is_obfuscated'] = self.check_obfuscation(url)
            
        except Exception as e:
            self.logger.error(f"Error extracting URL features from {url}: {str(e)}")
            # Set default values for all features
            for feature in self.get_feature_names():
                features[feature] = 0
        
        return features
    
    def calculate_entropy(self, text):
        """Calculate Shannon entropy of a string"""
        if not text:
            return 0
            
        entropy = 0
        for char in set(text):
            p_x = text.count(char) / len(text)
            entropy += -p_x * math.log2(p_x)
            
        return entropy
    
    def is_idn_domain(self, domain):
        """Check if domain uses Internationalized Domain Name (IDN)"""
        try:
            # Check if domain contains non-ASCII characters
            if any(ord(char) > 127 for char in domain):
                return True
            
            # Check for punycode encoding
            if domain.startswith('xn--'):
                return True
            
            # Try to encode as ASCII - if it fails, it's IDN
            domain.encode('ascii')
            return False
            
        except UnicodeEncodeError:
            return True
        except:
            return False
    
    def count_phishing_keywords(self, url):
        """Count phishing-related keywords in URL"""
        count = 0
        for keyword in self.phishing_keywords:
            if keyword in url:
                count += 1
        return count
    
    def check_obfuscation(self, url):
        """Check if URL uses obfuscation techniques"""
        obfuscation_indicators = [
            r'@',  # URL embedding
            r'//',  # Double slash
            r'\.\.',  # Directory traversal
            r'%[0-9a-fA-F]{2}',  # URL encoding
            r'&amp;',  # HTML encoding
            r'javascript:',  # JavaScript protocol
            r'data:',  # Data protocol
            r'vbscript:'  # VBScript protocol
        ]
        
        for pattern in obfuscation_indicators:
            if re.search(pattern, url, re.IGNORECASE):
                return True
        return False
    
    def get_feature_names(self):
        """Get list of all feature names"""
        return [f for f in FEATURE_SET if f.startswith(('url_', 'domain_', 'subdomain', 'path_', 'entropy_', 'is_', 'has_', 'tld_', 'num_'))]