import os

import requests
from django.http import HttpResponse
from rest_framework.decorators import api_view
from rest_framework.response import Response


@api_view(["GET"])
def server_certificate(request):
    try:
        response = requests.get(
            os.environ.get("PMYS_RADIUS_URL", "http://radius:8081").rstrip("/") + "/ca",
            headers={"X-PMYS-Internal": os.environ["PMYS_INTERNAL_TOKEN"]},
            timeout=(3, 10),
        )
        response.raise_for_status()
        certificate = response.json()["certificate"]
        result = HttpResponse(certificate, content_type="application/x-pem-file")
        result["Content-Disposition"] = 'attachment; filename="pmys-radius-ca.pem"'
        return result
    except Exception:
        return Response({"error": "RADIUS sunucu sertifikası şu anda alınamıyor."}, status=503)
