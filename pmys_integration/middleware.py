import hmac
import os
import re
from django.contrib.auth import get_user_model
from django.http import JsonResponse, HttpResponseRedirect
from django.utils.cache import add_never_cache_headers
from authentication.models.admin_info import ScreenLock
from django.urls import set_script_prefix
from django.utils.translation import override


class GatewayMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        path = request.path_info
        if path == "/health/":
            return self.get_response(request)
        expected = os.environ.get("PMYS_INTERNAL_TOKEN", "")
        supplied = request.headers.get("X-PMYS-Internal", "")
        if not expected or not hmac.compare_digest(expected, supplied):
            return JsonResponse({"error": "Trusted gateway required"}, status=403)
        request._dont_enforce_csrf_checks = True
        request.pmys_gateway = True
        if not path.startswith("/internal/"):
            username = request.headers.get("X-PMYS-User", "")
            if not username:
                return JsonResponse({"error": "User session required"}, status=401)
            user, created = get_user_model().objects.get_or_create(
                username="pmys_" + username[:145],
                defaults={"is_staff": True, "is_superuser": True, "is_active": True},
            )
            if created:
                user.set_unusable_password()
                user.save(update_fields=["password"])
            request.user = user
            request.pmys_username = username
        prefix = request.headers.get("X-Forwarded-Prefix", "/apps/" + os.environ["PMYS_MODULE_ID"])
        expected_prefixes = (
            "/apps/" + os.environ["PMYS_MODULE_ID"],
            "/api/modules/" + os.environ["PMYS_MODULE_ID"],
        )
        if prefix not in expected_prefixes:
            prefix = expected_prefixes[0]
        set_script_prefix(prefix + "/")
        key = request.headers.get("X-PMYS-Session", "")
        request.pmys_session = key if re.fullmatch("[a-f0-9]{64}", key) else ""
        if request.pmys_session and not path.startswith("/static/"):
            request.pmys_locked_at = ScreenLock.objects.filter(
                session_key=request.pmys_session
            ).values_list("locked_at", flat=True).first()
            if request.pmys_locked_at and not path.startswith("/lock/"):
                if request.method in {"GET", "HEAD"} and not path.startswith(("/api/", "/internal/")):
                    response = HttpResponseRedirect(prefix + "/lock/")
                else:
                    response = JsonResponse({"detail": "AEKS ekranı kilitli.", "locked": True}, status=423)
                add_never_cache_headers(response)
                return response
        if (
            request.method not in {"GET", "HEAD", "OPTIONS"}
            and path.startswith(("/api/admin/settings/", "/api/admin/profile/"))
            and request.headers.get("X-PMYS-Administrator") == "0"
        ):
            return JsonResponse({"error": "Bu ayarları yalnızca yönetici değiştirebilir."}, status=403)
        if path.startswith("/api/") and "text/html" in request.headers.get("Accept", ""):
            request.path = prefix + path
            with override("tr"):
                response = self.get_response(request)
        else:
            response = self.get_response(request)
        location = response.get("Location")
        if (
            location
            and location.startswith("/")
            and not location.startswith(("/apps/", "/api/modules/", "//"))
        ):
            response["Location"] = prefix + location
        mime = response.get("Content-Type", "")
        if not response.streaming and ("text/html" in mime or "javascript" in mime):
            text = response.content.decode(response.charset or "utf-8")
            routes = "tehdit_analiz|butunluk-ihlal-analiz|add-todo|delete-todo|update-todo|static|api|pending|forum_auth_yetki|devices|bilgi|log_yonetimi|suggestions|network-scan|device-posturing|posture|dashboard|todo|threats|integrity|lock|profile|settings|notifications|notifications-list|reports|competition|reports-consolidated|generate-pdf|violation-detail|agent-files-api|update-client-scan|delete-client|client-info|clients|logs|how-it-works|ws|login|logout"
            text = re.sub(
                r"""(["'`])/(?=(?:""" + routes + r""")(?:/|[?"'`]))""",
                lambda match: match[1] + prefix + "/",
                text,
            )
            text = re.sub(
                r"""(href|action)=(["'])/\2""",
                lambda match: match[1] + "=" + match[2] + prefix + "/" + match[2],
                text,
            )
            response.content = text.encode(response.charset or "utf-8")
            response["Content-Length"] = str(len(response.content))
        if request.pmys_session and not path.startswith("/static/"):
            add_never_cache_headers(response)
        response["X-Frame-Options"] = "SAMEORIGIN"
        return response
