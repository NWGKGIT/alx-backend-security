from celery import shared_task
from django.utils import timezone
from datetime import timedelta
from django.db.models import Count
from .models import RequestLog, SuspiciousIP

@shared_task
def detect_anomalies():
    """
    Task to identify and flag suspicious IPs based on:
    1. High request volume (>100 requests/hour)
    2. Access to sensitive paths (/admin, /login)
    """
    one_hour_ago = timezone.now() - timedelta(hours=1)
    
    # Group by IP and count requests in the last hour
    high_traffic_ips = (
        RequestLog.objects.filter(timestamp__gte=one_hour_ago)
        .values('ip_address')
        .annotate(request_count=Count('id'))
        .filter(request_count__gt=100)
    )
    
    for entry in high_traffic_ips:
        ip = entry['ip_address']
        count = entry['request_count']
        SuspiciousIP.objects.get_or_create(
            ip_address=ip,
            defaults={'reason': f'High traffic: {count} requests/hour'}
        )

    # Define sensitive paths to monitor
    sensitive_paths = ['/admin/', '/login/', '/admin', '/login']
    
    # Find logs accessing these paths in the last hour
    sensitive_logs = RequestLog.objects.filter(
        timestamp__gte=one_hour_ago,
        path__in=sensitive_paths
    )
    
    for log in sensitive_logs:
        SuspiciousIP.objects.get_or_create(
            ip_address=log.ip_address,
            defaults={'reason': f'Accessed sensitive path: {log.path}'}
        )