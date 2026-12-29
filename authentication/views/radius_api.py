import os

import requests
from cryptography.hazmat.primitives import serialization
from django.views.decorators.cache import never_cache
from django.http import HttpResponse
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .freeradius_utils import validated_ca


@never_cache
@api_view(["GET"])
def server_certificate(request):
    try:
        response = requests.get(
            os.environ.get("PMYS_RADIUS_URL", "http://radius:8081").rstrip("/") + "/ca",
            headers={"X-PMYS-Internal": os.environ["PMYS_INTERNAL_TOKEN"]},
            timeout=(3, 10),
        )
        response.raise_for_status()
        certificate = validated_ca(response.json()["certificate"]).public_bytes(
            serialization.Encoding.PEM
        )
        result = HttpResponse(certificate, content_type="application/x-pem-file")
        result["Content-Disposition"] = 'attachment; filename="pmys-radius-ca.pem"'
        return result
    except Exception:
        return Response({"error": "RADIUS sunucu sertifikası şu anda alınamıyor."}, status=503)
