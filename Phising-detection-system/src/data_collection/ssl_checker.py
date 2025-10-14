import socket
import ssl
import logging
from datetime import datetime
from OpenSSL import crypto
import idna
from config import CRAWLER_TIMEOUT

class SSLChecker:
    def __init__(self):
        self.logger = logging.getLogger(__name__)
    
    def get_ssl_info(self, domain):
        """Get SSL certificate information for a domain"""
        try:
            # Extract clean domain (remove protocol and path)
            clean_domain = domain.replace('http://', '').replace('https://', '').split('/')[0]
            
            # Create SSL context
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((clean_domain, 443), timeout=CRAWLER_TIMEOUT) as sock:
                with context.wrap_socket(sock, server_hostname=clean_domain) as ssock:
                    cert_bin = ssock.getpeercert(binary_form=True)
                    cert = ssock.getpeercert()
                    
                    # Parse certificate using OpenSSL for more details
                    x509 = crypto.load_certificate(crypto.FILETYPE_ASN1, cert_bin)
                    
                    info = {
                        'ssl_present': True,
                        'subject': self._parse_x509_name(x509.get_subject()),
                        'issuer': self._parse_x509_name(x509.get_issuer()),
                        'version': x509.get_version() + 1,  # OpenSSL version is 0-based
                        'serial_number': str(x509.get_serial_number()),
                        'signature_algorithm': x509.get_signature_algorithm().decode('utf-8'),
                        'not_before': self._parse_x509_time(x509.get_notBefore()),
                        'not_after': self._parse_x509_time(x509.get_notAfter()),
                    }
                    
                    # Add additional fields from SSL cert
                    if cert:
                        info.update({
                            'subject_alt_name': cert.get('subjectAltName', []),
                            'ocsp': cert.get('OCSP', []),
                            'ca_issuers': cert.get('caIssuers', []),
                            'crl_distribution_points': cert.get('crlDistributionPoints', [])
                        })
                    
                    # Calculate certificate validity period
                    not_before = datetime.strptime(info['not_before'], '%Y-%m-%d %H:%M:%S')
                    not_after = datetime.strptime(info['not_after'], '%Y-%m-%d %H:%M:%S')
                    current_time = datetime.now()
                    
                    info['is_cert_valid'] = not_before <= current_time <= not_after
                    info['days_until_expiry'] = (not_after - current_time).days
                    info['certificate_age_days'] = (current_time - not_before).days
                    
                    # Check for common SSL issues
                    info['has_ssl_issues'] = self._check_ssl_issues(info, clean_domain)
                    
                    return info
                    
        except socket.timeout:
            self.logger.warning(f"SSL check timeout for {domain}")
            return {'ssl_present': False, 'error': 'timeout'}
        except ConnectionRefusedError:
            self.logger.warning(f"SSL connection refused for {domain}")
            return {'ssl_present': False, 'error': 'connection_refused'}
        except ssl.SSLError as e:
            self.logger.warning(f"SSL error for {domain}: {str(e)}")
            return {'ssl_present': False, 'error': f'ssl_error: {str(e)}'}
        except Exception as e:
            self.logger.warning(f"SSL check failed for {domain}: {str(e)}")
            return {'ssl_present': False, 'error': str(e)}
    
    def _parse_x509_name(self, x509_name):
        """Parse X509 name object to dictionary"""
        result = {}
        for key, value in x509_name.get_components():
            key_str = key.decode('utf-8')
            value_str = value.decode('utf-8')
            result[key_str] = value_str
        return result
    
    def _parse_x509_time(self, time_bytes):
        """Parse X509 time bytes to string"""
        time_str = time_bytes.decode('utf-8')
        try:
            # Format: YYYYMMDDHHMMSSZ
            dt = datetime.strptime(time_str, '%Y%m%d%H%M%SZ')
            return dt.strftime('%Y-%m-%d %H:%M:%S')
        except:
            return time_str
    
    def _check_ssl_issues(self, ssl_info, domain):
        """Check for common SSL security issues"""
        issues = []
        
        # Check certificate expiration
        if ssl_info['days_until_expiry'] < 30:
            issues.append('certificate_expiring_soon')
        elif ssl_info['days_until_expiry'] < 0:
            issues.append('certificate_expired')
        
        # Check certificate validity period (too long might be suspicious)
        cert_age_days = ssl_info['certificate_age_days']
        if cert_age_days > 365 * 2:  # More than 2 years
            issues.append('long_validity_period')
        
        # Check subject common name matches domain
        subject_cn = ssl_info['subject'].get('CN', '')
        if subject_cn and domain not in subject_cn:
            issues.append('domain_name_mismatch')
        
        # Check for self-signed certificates
        issuer = ssl_info['issuer']
        subject = ssl_info['subject']
        if issuer == subject:
            issues.append('self_signed_certificate')
        
        # Check signature algorithm (weak algorithms)
        weak_algorithms = ['md5', 'sha1']
        algo = ssl_info['signature_algorithm'].lower()
        if any(weak in algo for weak in weak_algorithms):
            issues.append('weak_signature_algorithm')
        
        return issues
    
    def check_multiple_domains(self, domains):
        """Check SSL certificates for multiple domains"""
        results = {}
        for domain in domains:
            results[domain] = self.get_ssl_info(domain)
        return results