from django.urls import path
from . import views
from authentication.views.network_settings import network_settings

urlpatterns = [
    path("agent/heartbeat", views.heartbeat),
    path("agent/result", views.result),
    path("radius-settings", network_settings),
    path("summary", views.summary),
]
