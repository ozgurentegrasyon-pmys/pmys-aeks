from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from django.utils import timezone
from django.db.models import Q
from authentication.models.base import User
from authentication.utils import log_action
import logging
from django.db import connection

logger = logging.getLogger(__name__)


def device_list_view(request):
    query = request.GET.get("q")
    if query:
        devices = User.objects.filter(
            Q(hostname__icontains=query)
            | Q(ip_address__icontains=query)
            | Q(mac_address__icontains=query)
            | Q(device_unique_id__icontains=query)
        ).order_by("hostname")
    else:
        devices = User.objects.all().order_by("hostname")
    return render(request, "authentication/device_list.html", {"devices": devices, "query": query})


def format_mac_for_radius(mac_address):
    mac_clean = "".join((c for c in mac_address if c.isalnum())).upper()
    if len(mac_clean) != 12:
        return mac_address
    formatted_mac = "-".join((mac_clean[i : i + 2] for i in range(0, 12, 2)))
    return formatted_mac


def device_create_view(request):
    if request.method == "POST":
        hostname = request.POST.get("hostname")
        ip_address = request.POST.get("ip_address")
        mac_address_raw = request.POST.get("mac_address")
        role_str = request.POST.get("role")
        tpm_ek_key = request.POST.get("tpm_ek_key")
        bios_uuid = request.POST.get("bios_uuid")
        baseboard_serial = request.POST.get("baseboard_serial")
        disk_serial = request.POST.get("disk_serial")
        cpu_model = request.POST.get("cpu_model")
        device_unique_id = request.POST.get("device_unique_id")
        if not hostname or not ip_address or (not mac_address_raw) or (not role_str):
            messages.error(request, "Hostname, IP Adresi, MAC Adresi ve Rol zorunlu alanlardır.")
            context = request.POST.dict()
            if "mac_address" in context:
                context["mac_address"] = context["mac_address"].replace(":", "-")
            return render(request, "authentication/device_form.html", context)
        try:
            role = int(role_str)
        except ValueError:
            messages.error(request, "Rol sayısal olmalıdır.")
            context = request.POST.dict()
            if "mac_address" in context:
                context["mac_address"] = context["mac_address"].replace(":", "-")
            return render(request, "authentication/device_form.html", context)
        mac_address_radius_format = format_mac_for_radius(mac_address_raw)
        if mac_address_radius_format is None:
            messages.error(
                request,
                "MAC Adresi tam olarak 6 çift hane (XX-XX-XX-XX-XX-XX) formatında olmalıdır.",
            )
            context = request.POST.dict()
            if "mac_address" in context:
                context["mac_address"] = context["mac_address"].replace(":", "-")
            return render(request, "authentication/device_form.html", context)
        mac_address_django_format = mac_address_radius_format.replace("-", ":")
        if User.objects.filter(mac_address=mac_address_django_format).exists():
            messages.error(
                request,
                f"Bu MAC adresi ({mac_address_django_format}) zaten başka bir cihazda kayıtlı.",
            )
            context = request.POST.dict()
            if "mac_address" in context:
                context["mac_address"] = context["mac_address"].replace(":", "-")
            return render(request, "authentication/device_form.html", context)
        if (
            ip_address
            and ip_address != "Bilinmiyor"
            and User.objects.filter(ip_address=ip_address).exists()
        ):
            messages.warning(
                request,
                f"Bu IP adresi ({ip_address}) başka bir cihazda kayıtlı, ancak MAC kaydına devam ediliyor.",
            )
        try:
            new_device = User.objects.create(
                hostname=hostname,
                ip_address=ip_address,
                mac_address=mac_address_django_format,
                role=role,
                tpm_ek_key=tpm_ek_key or None,
                bios_uuid=bios_uuid or None,
                baseboard_serial=baseboard_serial or None,
                disk_serial=disk_serial or None,
                cpu_model=cpu_model or None,
                device_unique_id=device_unique_id or None,
                registered_at=timezone.now(),
            )
            radius_group_name = new_device.get_radius_group_name().lower()
            mac_for_value = mac_address_radius_format
            with connection.cursor() as cursor:
                cursor.execute(
                    "INSERT INTO radcheck (username, attribute, op, value) VALUES (%s, %s, %s, %s)",
                    [radius_group_name, "Calling-Station-Id", "==", mac_for_value],
                )
                cursor.execute(
                    "DELETE FROM radusergroup WHERE username = %s", [mac_address_django_format]
                )
            messages.success(
                request,
                f'Cihaz "{hostname}" başarıyla eklendi ve "{radius_group_name}" grubuna atandı.',
            )
            log_action(
                user=request.user,
                action_type="Cihaz Oluşturuldu",
                message=f"Yönetici tarafından '{new_device.hostname}' ({new_device.mac_address}) cihazı sisteme manuel olarak eklendi. Grup: {radius_group_name}",
                related_object=new_device,
            )
            return redirect("device_list")
        except Exception as e:
            messages.error(request, f"Cihaz eklenirken bir hata oluştu: {e}")
            logger.error(f"[ERROR] Device creation failed: {e}")
            log_action(
                user=request.user,
                action_type="Hata (Cihaz Oluşturma)",
                message=f"Yönetici '{request.user.username}', cihazı manuel olarak eklerken bir hata oluştu: {str(e)}",
            )
            context = request.POST.dict()
            if "mac_address" in context:
                context["mac_address"] = context["mac_address"].replace(":", "-")
            return render(request, "authentication/device_form.html", context)
    return render(request, "authentication/device_form.html", {})


def device_edit_view(request, device_id):
    device = get_object_or_404(User, id=device_id)
    if request.method == "POST":
        old_mac_django_format = device.mac_address
        old_ip = device.ip_address
        old_hostname = device.hostname
        new_hostname = request.POST.get("hostname")
        new_ip_address = request.POST.get("ip_address")
        new_mac_address_raw = request.POST.get("mac_address")
        new_role_str = request.POST.get("role")
        display_mac = new_mac_address_raw.replace(":", "-")
        try:
            new_role = int(new_role_str)
        except ValueError:
            messages.error(request, "Rol sayısal olmalıdır.")
            return render(
                request,
                "authentication/device_form.html",
                {"device": device, "display_mac_address": display_mac},
            )
        new_mac_radius_format = format_mac_for_radius(new_mac_address_raw)
        if new_mac_radius_format is None:
            messages.error(
                request,
                "MAC Adresi tam olarak 6 çift hane (XX-XX-XX-XX-XX-XX) formatında olmalıdır.",
            )
            return render(
                request,
                "authentication/device_form.html",
                {"device": device, "display_mac_address": display_mac},
            )
        new_mac_django_format = new_mac_radius_format.replace("-", ":")
        if (
            new_mac_django_format != old_mac_django_format
            and User.objects.filter(mac_address=new_mac_django_format).exists()
        ):
            messages.error(
                request, f"Bu MAC adresi ({new_mac_django_format}) zaten başka bir cihazda kayıtlı."
            )
            return render(
                request,
                "authentication/device_form.html",
                {"device": device, "display_mac_address": display_mac},
            )
        if (
            new_ip_address != old_ip
            and new_ip_address != "Bilinmiyor"
            and User.objects.filter(ip_address=new_ip_address).exists()
        ):
            messages.warning(
                request,
                f"Bu IP adresi ({new_ip_address}) başka bir cihazda kayıtlı, ancak MAC kaydına devam ediliyor.",
            )
        try:
            device.hostname = new_hostname
            device.ip_address = new_ip_address
            device.mac_address = new_mac_django_format
            device.role = new_role
            device.tpm_ek_key = request.POST.get("tpm_ek_key") or None
            device.bios_uuid = request.POST.get("bios_uuid") or None
            device.baseboard_serial = request.POST.get("baseboard_serial") or None
            device.disk_serial = request.POST.get("disk_serial") or None
            device.cpu_model = request.POST.get("cpu_model") or None
            device.device_unique_id = request.POST.get("device_unique_id") or None
            device.save()
            new_group_name = device.get_radius_group_name().lower()
            old_mac_radius_format = old_mac_django_format.replace(":", "-")
            with connection.cursor() as cursor:
                cursor.execute(
                    "DELETE FROM radcheck WHERE attribute = 'Calling-Station-Id' AND value = %s",
                    [old_mac_radius_format],
                )
                cursor.execute(
                    "DELETE FROM radusergroup WHERE username = %s", [old_mac_django_format]
                )
                cursor.execute(
                    "INSERT INTO radcheck (username, attribute, op, value) VALUES (%s, %s, %s, %s)",
                    [new_group_name, "Calling-Station-Id", "==", new_mac_radius_format],
                )
            messages.success(
                request,
                f'Cihaz "{device.hostname}" başarıyla güncellendi ve yeni grup "{new_group_name}" atandı.',
            )
            log_action(
                user=request.user,
                action_type="Cihaz Düzenlendi",
                message=f"'{old_hostname}' cihazı düzenlendi. Yeni Grup: {new_group_name}",
                related_object=device,
            )
            return redirect("device_list")
        except Exception as e:
            messages.error(request, f"Cihaz güncellenirken bir hata oluştu: {e}")
            logger.error(f"[ERROR] Device update failed: {e}")
            log_action(
                user=request.user,
                action_type="Hata (Cihaz Düzenleme)",
                message=f"Yönetici '{request.user.username}', '{old_hostname}' cihazını düzenlerken bir hata oluştu: {str(e)}",
            )
            return render(
                request,
                "authentication/device_form.html",
                {"device": device, "display_mac_address": display_mac},
            )
    display_mac = device.mac_address.replace(":", "-") if device.mac_address else ""
    context = {"device": device, "display_mac_address": display_mac}
    return render(request, "authentication/device_form.html", context)


def device_delete_view(request, device_id):
    device = get_object_or_404(User, id=device_id)
    if request.method == "POST":
        try:
            device_info = f"'{device.hostname}' ({device.mac_address})"
            radius_username_to_delete = device.mac_address
            mac_radius_format = radius_username_to_delete.replace(":", "-")
            device.delete()
            with connection.cursor() as cursor:
                cursor.execute(
                    "DELETE FROM radcheck WHERE attribute = 'Calling-Station-Id' AND value = %s",
                    [mac_radius_format],
                )
                cursor.execute(
                    "DELETE FROM radusergroup WHERE username = %s", [radius_username_to_delete]
                )
            messages.success(request, f"Cihaz {device_info} başarıyla silindi.")
            log_action(
                user=request.user,
                action_type="Cihaz Silindi",
                message=f"Yönetici tarafından {device_info} cihazı sistemden kalıcı olarak silindi.",
            )
        except Exception as e:
            messages.error(request, f"Cihaz silinirken bir hata oluştu: {e}")
            logger.error(f"[ERROR] Device deletion failed: {e}")
            log_action(
                user=request.user,
                action_type="Hata (Cihaz Silme)",
                message=f"Yönetici '{request.user.username}', '{device.hostname}' cihazını silerken bir hata oluştu: {str(e)}",
            )
        return redirect("device_list")
    messages.error(request, "Silme işlemi POST isteği ile yapılmalıdır.")
    return redirect("device_list")
