import re
import math
from bs4 import BeautifulSoup
import logging
from urllib.parse import urljoin, urlparse

class ContentFeatureExtractor:
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        
        # Common phishing page indicators
        self.phishing_indicators = [
            'login', 'signin', 'verify', 'authenticate', 'password',
            'account', 'security', 'banking', 'update', 'confirm'
        ]
        
        # Legitimate company names (would be loaded from CSE list)
        self.legitimate_companies = [
            'sbi', 'state bank', 'pnb', 'punjab national bank',
            'bank of india', 'canara bank', 'hdfc', 'icici'
        ]
    
    def extract_features(self, html_content, url):
        """Extract features from HTML content"""
        features = {}
        
        if not html_content:
            # Set default values for missing content
            for feature in self.get_feature_names():
                features[feature] = 0
            return features
            
        try:
            soup = BeautifulSoup(html_content, 'html.parser')
            
            # Basic page structure
            features['has_title'] = int(soup.title is not None and bool(soup.title.string))
            features['title_length'] = len(soup.title.string) if soup.title and soup.title.string else 0
            
            # Meta tags analysis
            meta_tags = soup.find_all('meta')
            features['num_meta_tags'] = len(meta_tags)
            features['has_description_meta'] = int(any('description' in str(tag.get('name', '')).lower() for tag in meta_tags))
            features['has_keywords_meta'] = int(any('keywords' in str(tag.get('name', '')).lower() for tag in meta_tags))
            
            # Favicon detection
            favicon = soup.find('link', rel=lambda x: x and 'icon' in x.lower())
            features['has_favicon'] = int(favicon is not None)
            
            # Image analysis
            images = soup.find_all('img')
            features['num_images'] = len(images)
            features['has_logo_images'] = self.detect_logo_images(images, soup)
            
            # Form analysis
            forms = soup.find_all('form')
            features['num_forms'] = len(forms)
            features['has_login_form'] = self.detect_login_forms(forms)
            features['has_password_field'] = self.detect_password_fields(forms)
            
            # Input field analysis
            input_fields = soup.find_all('input')
            features['num_input_fields'] = len(input_fields)
            features['num_password_inputs'] = len([i for i in input_fields if i.get('type') == 'password'])
            features['num_email_inputs'] = len([i for i in input_fields if i.get('type') == 'email'])
            features['num_text_inputs'] = len([i for i in input_fields if i.get('type') == 'text'])
            
            # Link analysis
            all_links = soup.find_all('a', href=True)
            features['num_links'] = len(all_links)
            features['external_links_ratio'] = self.calculate_external_links_ratio(all_links, url)
            features['internal_links_ratio'] = 1 - features['external_links_ratio']
            
            # Script analysis
            scripts = soup.find_all('script')
            features['num_scripts'] = len(scripts)
            features['has_external_scripts'] = int(any(script.get('src') for script in scripts))
            
            # Style analysis
            styles = soup.find_all('style')
            features['num_style_tags'] = len(styles)
            features['has_external_css'] = int(any(link.get('rel') == ['stylesheet'] for link in soup.find_all('link')))
            
            # Content analysis
            text_content = soup.get_text()
            features['text_length'] = len(text_content)
            features['word_count'] = len(text_content.split())
            features['phishing_keyword_density'] = self.calculate_keyword_density(text_content)
            features['suspicious_content_ratio'] = self.analyze_suspicious_content(soup)
            
            # Hidden content detection
            features['hidden_content_ratio'] = self.detect_hidden_content(soup)
            
            # Redirect detection
            features['has_redirect_meta'] = self.detect_redirect_meta(meta_tags)
            features['has_redirect_script'] = self.detect_redirect_script(scripts)
            
        except Exception as e:
            self.logger.error(f"Error extracting content features: {str(e)}")
            # Set default values for all features
            for feature in self.get_feature_names():
                features[feature] = 0
        
        return features
    
    def detect_logo_images(self, images, soup):
        """Detect if page contains logo images"""
        logo_indicators = ['logo', 'brand', 'header']
        for img in images:
            alt_text = img.get('alt', '').lower()
            src = img.get('src', '').lower()
            for indicator in logo_indicators:
                if indicator in alt_text or indicator in src:
                    return 1
        return 0
    
    def detect_login_forms(self, forms):
        """Detect login forms"""
        for form in forms:
            form_html = str(form).lower()
            if any(keyword in form_html for keyword in ['login', 'signin', 'auth', 'authenticate']):
                return 1
        return 0
    
    def detect_password_fields(self, forms):
        """Detect password fields in forms"""
        for form in forms:
            password_inputs = form.find_all('input', {'type': 'password'})
            if password_inputs:
                return 1
        return 0
    
    def calculate_external_links_ratio(self, links, base_url):
        """Calculate ratio of external to total links"""
        if not links:
            return 0
            
        base_domain = urlparse(base_url).netloc
        external_count = 0
        
        for link in links:
            href = link.get('href', '')
            if href.startswith(('http://', 'https://')):
                link_domain = urlparse(href).netloc
                if link_domain != base_domain:
                    external_count += 1
        
        return external_count / len(links)
    
    def calculate_keyword_density(self, text):
        """Calculate density of phishing-related keywords"""
        if not text:
            return 0
            
        text_lower = text.lower()
        keyword_count = sum(1 for keyword in self.phishing_indicators if keyword in text_lower)
        word_count = len(text_lower.split())
        
        return keyword_count / word_count if word_count > 0 else 0
    
    def analyze_suspicious_content(self, soup):
        """Analyze content for suspicious patterns"""
        suspicious_elements = 0
        total_elements = 0
        
        # Check for hidden iframes
        iframes = soup.find_all('iframe')
        for iframe in iframes:
            total_elements += 1
            style = iframe.get('style', '').lower()
            if 'display:none' in style or 'visibility:hidden' in style:
                suspicious_elements += 1
        
        # Check for suspicious meta tags
        meta_tags = soup.find_all('meta')
        for meta in meta_tags:
            total_elements += 1
            content = meta.get('content', '').lower()
            if 'url=' in content and 'http' in content:
                suspicious_elements += 1
        
        return suspicious_elements / total_elements if total_elements > 0 else 0
    
    def detect_hidden_content(self, soup):
        """Detect hidden content on the page"""
        hidden_selectors = [
            '[style*="display:none"]',
            '[style*="visibility:hidden"]',
            '[style*="opacity:0"]',
            '.hidden',
            '.invisible'
        ]
        
        total_elements = len(soup.find_all())
        if total_elements == 0:
            return 0
            
        hidden_count = 0
        for selector in hidden_selectors:
            hidden_count += len(soup.select(selector))
        
        return hidden_count / total_elements
    
    def detect_redirect_meta(self, meta_tags):
        """Detect meta tag redirects"""
        for meta in meta_tags:
            http_equiv = meta.get('http-equiv', '').lower()
            content = meta.get('content', '')
            if http_equiv == 'refresh' and 'url=' in content.lower():
                return 1
        return 0
    
    def detect_redirect_script(self, scripts):
        """Detect JavaScript redirects"""
        for script in scripts:
            script_content = script.string
            if script_content and any(redirect in script_content.lower() for redirect in 
                                   ['window.location', 'document.location', 'window.navigate']):
                return 1
        return 0
    
    def get_feature_names(self):
        """Get list of all content feature names"""
        return [
            'has_title', 'title_length', 'num_meta_tags', 'has_description_meta',
            'has_keywords_meta', 'has_favicon', 'num_images', 'has_logo_images',
            'num_forms', 'has_login_form', 'has_password_field', 'num_input_fields',
            'num_password_inputs', 'num_email_inputs', 'num_text_inputs', 'num_links',
            'external_links_ratio', 'internal_links_ratio', 'num_scripts', 'has_external_scripts',
            'num_style_tags', 'has_external_css', 'text_length', 'word_count',
            'phishing_keyword_density', 'suspicious_content_ratio', 'hidden_content_ratio',
            'has_redirect_meta', 'has_redirect_script'
        ]