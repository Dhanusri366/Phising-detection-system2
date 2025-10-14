import requests
import time
import random
from urllib.parse import urlparse
from bs4 import BeautifulSoup
import logging
from datetime import datetime
import socket
import ssl
import json
from config import CRAWLER_DELAY, CRAWLER_TIMEOUT, CRAWLER_MAX_RETRIES

class DomainCrawler:
    def __init__(self, delay=CRAWLER_DELAY, timeout=CRAWLER_TIMEOUT):
        self.delay = delay
        self.timeout = timeout
        self.user_agents = [
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.1.1 Safari/605.1.15',
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/92.0.4515.107 Safari/537.36',
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:90.0) Gecko/20100101 Firefox/90.0',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        ]
        self.session = requests.Session()
        self.logger = logging.getLogger(__name__)
        
        # Configure session to handle SSL issues
        self.session.verify = False
        requests.packages.urllib3.disable_warnings()
    
    def get_random_user_agent(self):
        return random.choice(self.user_agents)
    
    def fetch_url(self, url):
        """Fetch content from a URL with retry logic"""
        for attempt in range(CRAWLER_MAX_RETRIES):
            try:
                headers = {
                    'User-Agent': self.get_random_user_agent(),
                    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
                    'Accept-Language': 'en-US,en;q=0.5',
                    'Accept-Encoding': 'gzip, deflate',
                    'Connection': 'keep-alive',
                    'Upgrade-Insecure-Requests': '1',
                }
                
                response = self.session.get(
                    url, 
                    headers=headers, 
                    timeout=self.timeout,
                    allow_redirects=True,
                    stream=True
                )
                
                time.sleep(self.delay)  # Be polite to servers
                
                if response.status_code == 200:
                    content = response.text
                    self.logger.info(f"Successfully fetched {url} (Status: {response.status_code})")
                    return content, response.url, response.status_code, response.headers
                else:
                    self.logger.warning(f"Non-200 status for {url}: {response.status_code}")
                    return None, url, response.status_code, response.headers
                    
            except requests.exceptions.Timeout:
                self.logger.warning(f"Timeout fetching {url} (attempt {attempt + 1}/{CRAWLER_MAX_RETRIES})")
                if attempt == CRAWLER_MAX_RETRIES - 1:
                    return None, url, None, None
                    
            except requests.exceptions.ConnectionError:
                self.logger.warning(f"Connection error fetching {url} (attempt {attempt + 1}/{CRAWLER_MAX_RETRIES})")
                if attempt == CRAWLER_MAX_RETRIES - 1:
                    return None, url, None, None
                    
            except requests.exceptions.RequestException as e:
                self.logger.warning(f"Request exception fetching {url}: {str(e)} (attempt {attempt + 1}/{CRAWLER_MAX_RETRIES})")
                if attempt == CRAWLER_MAX_RETRIES - 1:
                    return None, url, None, None
                    
            except Exception as e:
                self.logger.error(f"Unexpected error fetching {url}: {str(e)}")
                return None, url, None, None
        
        return None, url, None, None
    
    def extract_page_features(self, html_content):
        """Extract features from HTML content"""
        features = {}
        
        if not html_content:
            return features
            
        try:
            soup = BeautifulSoup(html_content, 'html.parser')
            
            # Favicon detection
            favicon = soup.find('link', rel=lambda x: x and 'icon' in x.lower()) or \
                     soup.find('link', rel='shortcut icon')
            features['has_favicon'] = int(favicon is not None)
            
            # Image analysis
            images = soup.find_all('img')
            features['num_images'] = len(images)
            
            # Form analysis
            forms = soup.find_all('form')
            login_forms = 0
            password_fields = 0
            
            for form in forms:
                form_html = str(form).lower()
                if any(keyword in form_html for keyword in ['login', 'signin', 'auth', 'authenticate']):
                    login_forms += 1
                
                password_inputs = form.find_all('input', {'type': 'password'})
                if password_inputs:
                    password_fields += 1
            
            features['has_login_form'] = int(login_forms > 0)
            features['has_password_field'] = int(password_fields > 0)
            
            # Link analysis
            all_links = soup.find_all('a', href=True)
            external_links = 0
            internal_links = 0
            
            for link in all_links:
                href = link['href']
                if href.startswith(('http://', 'https://')):
                    external_links += 1
                else:
                    internal_links += 1
            
            total_links = len(all_links)
            if total_links > 0:
                features['external_links_ratio'] = external_links / total_links
                features['internal_links_ratio'] = internal_links / total_links
            else:
                features['external_links_ratio'] = 0
                features['internal_links_ratio'] = 0
            
            # Meta tags analysis
            meta_tags = soup.find_all('meta')
            features['num_meta_tags'] = len(meta_tags)
            
            # Script analysis
            scripts = soup.find_all('script')
            features['num_scripts'] = len(scripts)
            
            # Title analysis
            title = soup.find('title')
            features['has_title'] = int(title is not None)
            if title:
                features['title_length'] = len(title.get_text().strip())
            else:
                features['title_length'] = 0
                
        except Exception as e:
            self.logger.error(f"Error extracting page features: {str(e)}")
            
        return features
    
    def get_dns_info(self, domain):
        """Get DNS information for a domain"""
        try:
            # Remove protocol and path
            clean_domain = domain.replace('http://', '').replace('https://', '').split('/')[0]
            
            info = {}
            info['ip_address'] = socket.gethostbyname(clean_domain)
            
            # Get additional DNS records if possible
            try:
                info['mx_records'] = socket.getaddrinfo(clean_domain, None, socket.AF_INET)
            except:
                info['mx_records'] = []
                
            return info
            
        except Exception as e:
            self.logger.warning(f"DNS lookup failed for {domain}: {str(e)}")
            return {}
    
    def save_screenshot_info(self, url, output_path):
        """Save screenshot information (placeholder for actual screenshot functionality)"""
        try:
            screenshot_info = {
                'url': url,
                'screenshot_path': output_path,
                'timestamp': datetime.now().isoformat(),
                'status': 'requested'
            }
            
            # In a real implementation, this would use Selenium or similar to take screenshots
            self.logger.info(f"Screenshot requested for {url} -> {output_path}")
            
            return screenshot_info
            
        except Exception as e:
            self.logger.error(f"Error saving screenshot info: {str(e)}")
            return None
    
    def crawl_domain(self, domain, take_screenshot=False):
        """Comprehensive domain crawling"""
        start_time = datetime.now()
        
        try:
            # Ensure domain has protocol
            if not domain.startswith(('http://', 'https://')):
                domain = f"http://{domain}"
            
            # Fetch content
            html, final_url, status_code, headers = self.fetch_url(domain)
            
            # Extract features
            content_features = self.extract_page_features(html) if html else {}
            
            # Get DNS info
            dns_info = self.get_dns_info(domain)
            
            # Prepare result
            result = {
                'original_domain': domain,
                'final_url': final_url,
                'status_code': status_code,
                'content_features': content_features,
                'dns_info': dns_info,
                'headers': dict(headers) if headers else {},
                'crawl_timestamp': start_time.isoformat(),
                'crawl_duration': (datetime.now() - start_time).total_seconds(),
                'success': html is not None
            }
            
            # Take screenshot if requested
            if take_screenshot and html:
                screenshot_path = f"screenshots/{final_url.replace('://', '_').replace('/', '_')}.png"
                screenshot_info = self.save_screenshot_info(final_url, screenshot_path)
                result['screenshot_info'] = screenshot_info
            
            return result
            
        except Exception as e:
            self.logger.error(f"Error crawling domain {domain}: {str(e)}")
            return {
                'original_domain': domain,
                'error': str(e),
                'crawl_timestamp': start_time.isoformat(),
                'success': False
            }