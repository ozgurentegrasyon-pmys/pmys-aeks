from django.shortcuts import render
from django.db.models import Q
from django.core.paginator import Paginator, EmptyPage, PageNotAnInteger
from authentication.models.LogEntry_tablo import LogYonetimi


def log_olay_yonetimi_view(request):
    query = request.GET.get("q")
    page = request.GET.get("page", 1)
    logs_list = LogYonetimi.objects.all()
    if query:
        logs_list = logs_list.filter(
            Q(action_type__icontains=query)
            | Q(message__icontains=query)
            | Q(user__username__icontains=query)
        )
    logs_list = logs_list.order_by("-action_time")
    paginator = Paginator(logs_list, 30)
    try:
        logs = paginator.page(page)
    except PageNotAnInteger:
        logs = paginator.page(1)
    except EmptyPage:
        logs = paginator.page(paginator.num_pages)
    context = {"logs": logs, "query": query}
    return render(request, "authentication/log_olay_yonetimi.html", context)
