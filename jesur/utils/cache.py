import json
import os
import re
from functools import lru_cache
from threading import RLock

from jesur.utils.files import atomic_text_writer


@lru_cache(maxsize=100)
def _compile_pattern(pattern: str):
    return re.compile(pattern)


class CacheManager:
    """Manage compiled-pattern and persistent Geo-IP caches."""
    
    def __init__(self):
        self.lock = RLock()
        self.geo_ip_cache_file = "geo_ip_cache.json"
    
    def get_compiled_pattern(self, pattern):
        """Get compiled regex pattern from cache."""
        return _compile_pattern(pattern)
    
    def load_geo_ip_cache(self):
        """Load geo IP cache from file."""
        try:
            with self.lock:
                if os.path.exists(self.geo_ip_cache_file):
                    with open(self.geo_ip_cache_file, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                    return data if isinstance(data, dict) else {}
        except (IOError, OSError) as e:
            from jesur.utils.logger import log_debug
            log_debug(f"Failed to load geo IP cache: {e}")
        except json.JSONDecodeError as e:
            from jesur.utils.logger import log_debug
            log_debug(f"Invalid JSON in geo IP cache: {e}")
        except Exception as e:
            from jesur.utils.logger import log_debug
            log_debug(f"Unexpected error loading geo IP cache: {e}")
        return {}

    def save_geo_ip_cache(self, cache_data):
        """Atomically save geo IP cache so interruption cannot corrupt it."""
        try:
            cache_path = os.path.abspath(self.geo_ip_cache_file)
            with self.lock:
                with atomic_text_writer(cache_path) as f:
                    json.dump(cache_data, f)
        except (IOError, OSError) as e:
            from jesur.utils.logger import log_debug
            log_debug(f"Failed to save geo IP cache: {e}")
        except Exception as e:
            from jesur.utils.logger import log_debug
            log_debug(f"Unexpected error saving geo IP cache: {e}")

    def clear_geo_ip_cache(self) -> bool:
        """Remove the persistent Geo-IP cache if present."""
        try:
            with self.lock:
                os.unlink(self.geo_ip_cache_file)
            return True
        except FileNotFoundError:
            return False
        except OSError as e:
            from jesur.utils.logger import log_debug
            log_debug(f"Failed to clear geo IP cache: {e}")
            raise
            
    def clear_cache(self):
        """Clear in-memory compiled patterns."""
        with self.lock:
            _compile_pattern.cache_clear()

# Global instance
cache_manager = CacheManager()
