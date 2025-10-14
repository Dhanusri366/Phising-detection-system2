import whois
import logging
from datetime import datetime
import time
from config import CRAWLER_DELAY

class WHOISClient:
    def __init__(self):
        self.logger = logging.getLogger(__name__)
    
    def get_whois_info(self, domain):
        """Get WHOIS information for a domain"""
        try:
            # Add delay to be respectful to WHOIS servers
            time.sleep(CRAWLER_DELAY)
            
            # Extract clean domain (remove protocol and path)
            clean_domain = domain.replace('http://', '').replace('https://', '').split('/')[0]
            
            whois_data = whois.whois(clean_domain)
            
            info = {
                'domain_name': self._format_value(whois_data.domain_name),
                'registrar': self._format_value(whois_data.registrar),
                'whois_server': self._format_value(whois_data.whois_server),
                'creation_date': self._format_date(whois_data.creation_date),
                'expiration_date': self._format_date(whois_data.expiration_date),
                'updated_date': self._format_date(whois_data.updated_date),
                'name_servers': self._format_value(whois_data.name_servers),
                'status': self._format_value(whois_data.status),
                'emails': self._format_value(whois_data.emails),
                'org': self._format_value(whois_data.org),
                'country': self._format_value(whois_data.country),
                'city': self._format_value(whois_data.city),
                'state': self._format_value(whois_data.state),
                'address': self._format_value(whois_data.address),
                'zipcode': self._format_value(whois_data.zipcode)
            }
            
            # Calculate domain age
            if info['creation_date']:
                try:
                    creation_date = datetime.fromisoformat(info['creation_date'].replace('Z', '+00:00'))
                    domain_age = (datetime.now() - creation_date).days
                    info['domain_age_days'] = domain_age
                except:
                    info['domain_age_days'] = -1
            else:
                info['domain_age_days'] = -1
            
            # Check if WHOIS is protected
            info['is_whois_protected'] = self._check_whois_protection(whois_data)
            
            # Calculate days until expiration
            if info['expiration_date']:
                try:
                    exp_date = datetime.fromisoformat(info['expiration_date'].replace('Z', '+00:00'))
                    days_until_expiry = (exp_date - datetime.now()).days
                    info['days_until_expiry'] = days_until_expiry
                except:
                    info['days_until_expiry'] = -1
            else:
                info['days_until_expiry'] = -1
            
            return info
            
        except Exception as e:
            self.logger.warning(f"WHOIS lookup failed for {domain}: {str(e)}")
            return {
                'domain_age_days': -1,
                'is_whois_protected': False,
                'days_until_expiry': -1,
                'error': str(e)
            }
    
    def _format_value(self, value):
        """Format WHOIS values"""
        if not value:
            return None
        
        if isinstance(value, list):
            return [str(v) for v in value] if value else None
        else:
            return str(value)
    
    def _format_date(self, date_value):
        """Format date values from WHOIS data"""
        if not date_value:
            return None
        
        if isinstance(date_value, list):
            date_value = date_value[0]
        
        if isinstance(date_value, datetime):
            return date_value.isoformat()
        elif isinstance(date_value, str):
            # Try to parse string date
            try:
                # Common WHOIS date formats
                for fmt in ['%Y-%m-%d %H:%M:%S', '%Y-%m-%d', '%d-%b-%Y', '%Y/%m/%d']:
                    try:
                        parsed = datetime.strptime(date_value, fmt)
                        return parsed.isoformat()
                    except:
                        continue
                return date_value
            except:
                return date_value
        else:
            return str(date_value)
    
    def _check_whois_protection(self, whois_data):
        """Check if WHOIS information is protected"""
        protected_indicators = [
            'privacy',
            'protect',
            'anonymous',
            'redacted',
            'data protected',
            'whois guard',
            'identity protect'
        ]
        
        registrar = str(whois_data.registrar or '').lower()
        name = str(whois_data.name or '').lower()
        org = str(whois_data.org or '').lower()
        
        # Check registrar for protection services
        for indicator in protected_indicators:
            if (indicator in registrar or 
                indicator in name or 
                indicator in org):
                return True
        
        # Check if contact information is hidden
        if (whois_data.name and 'redacted' in str(whois_data.name).lower()):
            return True
            
        if (whois_data.org and 'redacted' in str(whois_data.org).lower()):
            return True
        
        return False