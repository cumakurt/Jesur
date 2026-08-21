import ipaddress
import os
import time
import requests
from jesur.utils.cache import cache_manager

def get_country_ip_ranges(country_code, cache_ttl_seconds=24 * 60 * 60, force_refresh=False):
    """Get IP ranges for a specific country using RIPEstat API"""
    country_code = str(country_code or '').strip().upper()
    if len(country_code) != 2 or not country_code.isascii() or not country_code.isalpha():
        print(f"[-] Invalid country code: {country_code or '<empty>'}")
        return []
    
    # Load cache
    geo_cache = cache_manager.load_geo_ip_cache()
    
    # Check cache first
    cached_entry = geo_cache.get(country_code)
    cached_ranges = None
    updated_at = 0.0
    if isinstance(cached_entry, dict):
        cached_ranges = cached_entry.get('ranges')
        try:
            updated_at = float(cached_entry.get('updated_at', 0))
        except (TypeError, ValueError):
            updated_at = 0.0
    elif isinstance(cached_entry, list):
        cached_ranges = cached_entry
        try:
            updated_at = os.path.getmtime(cache_manager.geo_ip_cache_file)
        except OSError:
            # Legacy cache entries did not carry a timestamp. If a cache
            # backend supplies one without a file (for example in-memory),
            # accept it for this run instead of forcing an avoidable request.
            updated_at = time.time()
    cache_is_fresh = (
        not force_refresh
        and isinstance(cached_ranges, list)
        and bool(cached_ranges)
        and cache_ttl_seconds > 0
        and time.time() - updated_at <= cache_ttl_seconds
    )
    parsed_cached_networks = []
    if isinstance(cached_ranges, list):
        for net_str in cached_ranges:
            if not isinstance(net_str, str):
                continue
            try:
                network = ipaddress.ip_network(net_str, strict=False)
                if isinstance(network, ipaddress.IPv4Network):
                    parsed_cached_networks.append(network)
            except (TypeError, ValueError):
                continue
    if cache_is_fresh and parsed_cached_networks:
        print(f"[*] Loading {country_code} IP ranges from cache...")
        return parsed_cached_networks
    
    print(f"[*] Fetching IP ranges for {country_code}...")
    networks = []
    
    try:
        # RIPE API endpoint
        url = "https://stat.ripe.net/data/country-resource-list/data.json"
        response = requests.get(url, params={'resource': country_code}, timeout=30)
        response.raise_for_status()
        data = response.json()
        
        if data.get('status') == 'ok':
            # Get IPv4 ranges
            serialized_networks = []
            ipv4_ranges = data.get('data', {}).get('resources', {}).get('ipv4', [])
            if not isinstance(ipv4_ranges, list):
                raise ValueError("RIPEstat response contains an invalid IPv4 resource list")
            for ip_range in ipv4_ranges:
                if not isinstance(ip_range, str):
                    continue
                try:
                    # Convert to CIDR network
                    if '/' not in ip_range:
                        ip_range = f"{ip_range}/32"
                    network = ipaddress.IPv4Network(ip_range, strict=False)
                    networks.append(network)
                    serialized_networks.append(str(network))
                except ValueError:
                    continue
            
            # Cache the results
            geo_cache[country_code] = {
                'updated_at': time.time(),
                'ranges': serialized_networks,
            }
            cache_manager.save_geo_ip_cache(geo_cache)
            
            print(f"[+] Found {len(networks)} networks for {country_code}")
            return networks
        print(f"[-] RIPEstat returned an unsuccessful response for {country_code}")
    except requests.RequestException as e:
        print(f"[-] Error fetching IP ranges: {e}")
    except (TypeError, ValueError, KeyError) as e:
        print(f"[-] Invalid RIPEstat response: {e}")
    
    if parsed_cached_networks:
        print(f"[!] Using stale cached IP ranges for {country_code} after refresh failure")
        return parsed_cached_networks
    return networks

def list_country_codes():
    """List all available country codes"""
    country_codes = {
        'af_AF': 'Afghanistan',
        'al_AL': 'Albania',
        'dz_DZ': 'Algeria',
        'ad_AD': 'Andorra',
        'ao_AO': 'Angola',
        'ag_AG': 'Antigua and Barbuda',
        'ar_AR': 'Argentina',
        'am_AM': 'Armenia',
        'au_AU': 'Australia',
        'at_AT': 'Austria',
        'az_AZ': 'Azerbaijan',
        'bs_BS': 'Bahamas',
        'bh_BH': 'Bahrain',
        'bd_BD': 'Bangladesh',
        'bb_BB': 'Barbados',
        'by_BY': 'Belarus',
        'be_BE': 'Belgium',
        'bz_BZ': 'Belize',
        'bj_BJ': 'Benin',
        'bt_BT': 'Bhutan',
        'bo_BO': 'Bolivia',
        'ba_BA': 'Bosnia and Herzegovina',
        'bw_BW': 'Botswana',
        'br_BR': 'Brazil',
        'bn_BN': 'Brunei',
        'bg_BG': 'Bulgaria',
        'bf_BF': 'Burkina Faso',
        'bi_BI': 'Burundi',
        'kh_KH': 'Cambodia',
        # ... (Shortened list for brevity, original list is huge)
        'tr_TR': 'Turkey',
        'us_US': 'United States',
        'uk_GB': 'United Kingdom',
        'de_DE': 'Germany'
    }
    
    print("\nAvailable Country Codes (Top Used):")
    print("-" * 50)
    print(f"{'Code':<10} {'Country':<30}")
    print("-" * 50)
    for code, country in sorted(country_codes.items()):
        print(f"{code:<10} {country:<30}")
    print("\n(Note: This is a truncated list for display. All standard codes are supported.)")
