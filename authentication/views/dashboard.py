from django.shortcuts import render, get_object_or_404
from django.http import JsonResponse
from authentication.models.base import User, Pending
from authentication.models.todo import Todo
from authentication.models.tehdit_tablo import Threat
from django.views.decorators.http import require_GET, require_POST, require_http_methods
from django.db import transaction
from django.db.models import Count, Q
import json
from authentication.models.network_scan_device import NetworkScanDevice
from django.utils import timezone


@require_GET
def dashboard_view(request):
    threshold = timezone.now() - User.ONLINE_WINDOW
    devices = User.objects.aggregate(
        DB_total_devices_count=Count("pk"),
        total_devices_count=Count("last_seen"),
        online_devices_count=Count("pk", filter=Q(last_seen__gte=threshold)),
        offline_devices_count=Count("pk", filter=Q(last_seen__lt=threshold)),
        admin_count=Count("pk", filter=Q(role=1)),
        employee_count=Count("pk", filter=Q(role=2)),
        guest_count=Count("pk", filter=Q(role=3)),
        iot_count=Count("pk", filter=Q(role=4)),
        quarantine_count=Count("pk", filter=Q(role=5)),
    )
    scan = NetworkScanDevice.objects.aggregate(
        registered_scan_count=Count("pk", filter=Q(is_registered=True)),
        not_registered_scan_count=Count("pk", filter=Q(is_registered=False)),
    )
    threats = Threat.objects.filter(is_archived=False).aggregate(
        resolved_threats_count=Count("pk", filter=Q(is_resolved=True)),
        unresolved_threats_count=Count("pk", filter=Q(is_resolved=False)),
    )
    context = {
        **devices,
        **scan,
        **threats,
        "pending_count": Pending.objects.filter(status__in=Pending.REVIEW_STATUSES).count(),
        "todos": Todo.objects.order_by("-created_at", "-pk"),
        "threat_count": threats["unresolved_threats_count"],
    }
    return render(request, "authentication/dashboard.html", context)


def todo_data(request):
    try:
        data = json.loads(request.body)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict) or not data or data.keys() - {"content", "is_completed"}:
        return None
    if "content" in data:
        if not isinstance(data["content"], str) or not data["content"].strip():
            return None
        data["content"] = data["content"].strip()
    if "is_completed" in data and not isinstance(data["is_completed"], bool):
        return None
    return data


def todo_response(todo, status=200):
    return JsonResponse(
        {"id": todo.id, "content": todo.content, "is_completed": todo.is_completed}, status=status
    )


@require_POST
def add_todo(request):
    data = todo_data(request)
    if not data or "content" not in data:
        return JsonResponse({"error": "Görevin içeriğini yazın."}, status=400)
    return todo_response(Todo.objects.create(**data), 201)


@require_http_methods(["DELETE"])
def delete_todo(request, todo_id):
    todo = get_object_or_404(Todo, id=todo_id)
    todo.delete()
    return JsonResponse({"status": "success"})


@require_http_methods(["PUT"])
@transaction.atomic
def update_todo(request, todo_id):
    data = todo_data(request)
    if data is None:
        return JsonResponse({"error": "Görev bilgilerini kontrol edin."}, status=400)
    todo = get_object_or_404(Todo.objects.select_for_update(), id=todo_id)
    for field, value in data.items():
        setattr(todo, field, value)
    todo.save(update_fields=list(data))
    return todo_response(todo)
