from django.http import JsonResponse
from django.shortcuts import render
from django.views.decorators.http import require_http_methods

from authentication.management.commands.generate_suggestions import refresh_suggestions
from authentication.models import Suggestion


@require_http_methods(["GET", "POST"])
def oneri_paneli(request):
    if request.method == "POST":
        action = request.POST.get("action")
        if action == "refresh":
            return JsonResponse({"success": True, "created": refresh_suggestions()})
        key = request.POST.get("suggestion_id", "")
        if action != "dismiss" or not (
            key.isascii() and key.isdecimal() and len(key) <= 19 and 0 < int(key) < 2**63
        ):
            return JsonResponse(
                {"success": False, "message": "Geçerli bir öneri seçin."}, status=400
            )
        if not Suggestion.objects.filter(pk=int(key)).update(is_dismissed=True):
            return JsonResponse({"success": False, "message": "Öneri bulunamadı."}, status=404)
        return JsonResponse({"success": True, "message": "Öneri listeden kaldırıldı."})
    suggestions = Suggestion.objects.filter(is_dismissed=False).order_by("-created_at", "-pk")
    return render(request, "authentication/oneri_paneli.html", {"suggestions": suggestions})
