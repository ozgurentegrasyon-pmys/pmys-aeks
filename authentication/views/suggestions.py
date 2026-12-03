from django.shortcuts import render
from django.http import JsonResponse
from authentication.models import Suggestion
import logging

logger = logging.getLogger(__name__)


def oneri_paneli(request):
    if request.method == "POST":
        action = request.POST.get("action")
        suggestion_id = request.POST.get("suggestion_id")
        if action == "dismiss" and suggestion_id:
            try:
                suggestion = Suggestion.objects.get(id=suggestion_id)
                suggestion.is_dismissed = True
                suggestion.save()
                return JsonResponse({"success": True, "message": "Öneri başarıyla yoksayıldı."})
            except Suggestion.DoesNotExist:
                return JsonResponse({"success": False, "message": "Öneri bulunamadı."}, status=404)
    suggestions = Suggestion.objects.filter(is_dismissed=False).order_by("-created_at")
    context = {"suggestions": suggestions}
    return render(request, "authentication/oneri_paneli.html", context)
