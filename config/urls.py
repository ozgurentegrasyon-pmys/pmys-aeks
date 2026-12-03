from django.urls import include, path

from pmys_integration.common import health

urlpatterns = [
    path("health/", health),
    path("internal/", include("pmys_integration.urls")),
    path("", include("authentication.urls")),
]
