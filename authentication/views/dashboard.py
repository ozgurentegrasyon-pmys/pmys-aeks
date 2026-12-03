from django.shortcuts import render, get_object_or_404
from django.http import JsonResponse
from authentication.models.base import User, Pending
from authentication.models.todo import Todo
from authentication.models.tehdit_tablo import Threat
from django.views.decorators.csrf import csrf_exempt
import json
from authentication.models.network_scan_device import NetworkScanDevice
from django.utils import timezone


def dashboard_view(request):
    threshold = timezone.now() - User.ONLINE_WINDOW
    active_devices = User.objects.filter(last_seen__isnull=False)
    total_devices_count = active_devices.count()
    online_devices_count = active_devices.filter(last_seen__gte=threshold).count()
    offline_devices_count = total_devices_count - online_devices_count
    registered_scan_count = NetworkScanDevice.objects.filter(is_registered=True).count()
    not_registered_scan_count = NetworkScanDevice.objects.filter(is_registered=False).count()
    resolved_threats_count = Threat.objects.filter(is_resolved=True).count()
    unresolved_threats_count = Threat.objects.filter(is_resolved=False).count()
    threat_count = unresolved_threats_count
    role_counts = {
        "admin_count": User.objects.filter(role=1).count(),
        "employee_count": User.objects.filter(role=2).count(),
        "guest_count": User.objects.filter(role=3).count(),
        "iot_count": User.objects.filter(role=4).count(),
        "quarantine_count": User.objects.filter(role=5).count(),
        "contractor_count": User.objects.filter(role=6).count(),
    }
    DB_total_devices_count = User.objects.count()
    pending_count = Pending.objects.filter(status__in=Pending.REVIEW_STATUSES).count()
    todos = Todo.objects.all().order_by("-created_at")
    context = {
        "total_devices_count": total_devices_count,
        "DB_total_devices_count": DB_total_devices_count,
        "online_devices_count": online_devices_count,
        "offline_devices_count": offline_devices_count,
        "pending_count": pending_count,
        "threat_count": threat_count,
        "resolved_threats_count": resolved_threats_count,
        "unresolved_threats_count": unresolved_threats_count,
        "registered_scan_count": registered_scan_count,
        "not_registered_scan_count": not_registered_scan_count,
        "todos": todos,
        **role_counts,
    }
    return render(request, "authentication/dashboard.html", context)


@csrf_exempt
def add_todo(request):
    if request.method == "POST":
        try:
            data = json.loads(request.body)
            content = data.get("content")
            if content:
                new_todo = Todo.objects.create(content=content)
                return JsonResponse(
                    {
                        "id": new_todo.id,
                        "content": new_todo.content,
                        "is_completed": new_todo.is_completed,
                    },
                    status=201,
                )
            return JsonResponse({"error": "Content is required."}, status=400)
        except json.JSONDecodeError:
            return JsonResponse({"error": "Invalid JSON."}, status=400)
    return JsonResponse({"error": "Bu HTTP yöntemi desteklenmiyor."}, status=405)


@csrf_exempt
def delete_todo(request, todo_id):
    if request.method == "DELETE":
        todo = get_object_or_404(Todo, id=todo_id)
        todo.delete()
        return JsonResponse({"status": "success"}, status=200)
    return JsonResponse({"error": "Bu HTTP yöntemi desteklenmiyor."}, status=405)


@csrf_exempt
def update_todo(request, todo_id):
    if request.method == "PUT":
        try:
            todo = get_object_or_404(Todo, id=todo_id)
            data = json.loads(request.body)
            if "is_completed" in data:
                todo.is_completed = data.get("is_completed", todo.is_completed)
            if "content" in data:
                todo.content = data.get("content", todo.content)
            todo.save()
            return JsonResponse(
                {"id": todo.id, "content": todo.content, "is_completed": todo.is_completed},
                status=200,
            )
        except json.JSONDecodeError:
            return JsonResponse({"error": "Invalid JSON."}, status=400)
    return JsonResponse({"error": "Bu HTTP yöntemi desteklenmiyor."}, status=405)
