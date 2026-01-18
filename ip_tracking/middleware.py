from django.http import HttpResponseForbidden
from django.core.cache import cache
from .models import RequestLog, BlockedIP
import requests

class IPTrackingMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0]
        else:
            ip = request.META.get('REMOTE_ADDR')

        # Task 1: Blacklist Check
        if BlockedIP.objects.filter(ip_address=ip).exists():
            return HttpResponseForbidden("Your IP is blocked.")

        # Task 2: Geolocation with Caching
        geo_data = self.get_geolocation(ip)

        # Task 0 & 2: Logging
        RequestLog.objects.create(
            ip_address=ip,
            path=request.path,
            country=geo_data.get('country'),
            city=geo_data.get('city')
        )

        response = self.get_response(request)
        return response

    def get_geolocation(self, ip):
        # Check cache first
        cache_key = f"geo_ip_{ip}"
        cached_data = cache.get(cache_key)
        
        if cached_data:
            return cached_data

        # If not in cache, fetch from API
        # Using ip-api.com as a free example (no key required for basic use)
        # In a real scenario or if 'django-ipgeolocation' is enforced, adjust accordingly.
        try:
            response = requests.get(f'http://ip-api.com/json/{ip}')
            data = response.json()
            if data.get('status') == 'success':
                result = {
                    'country': data.get('country'),
                    'city': data.get('city')
                }
            else:
                result = {'country': 'Unknown', 'city': 'Unknown'}
        except Exception:
            result = {'country': 'Error', 'city': 'Error'}

        # Cache for 24 hours (86400 seconds)
        cache.set(cache_key, result, 86400)
        return result