from rest_framework.decorators import api_view
from rest_framework.response import Response
from rest_framework import status
from authentication.models.admin_info import AdminUserInfo
from django.shortcuts import render
from authentication.utils import log_action
from authentication.views.network_settings import public_network_settings
from django.views.decorators.cache import never_cache
import logging

logger = logging.getLogger(__name__)


@never_cache
@api_view(["GET"])
def get_admin_info(request):
    try:
        admin_info, created = AdminUserInfo.objects.get_or_create(
            pk=1, defaults={"username": "Admin"}
        )
        return Response(
            {
                "username": admin_info.username,
                "has_password": admin_info.has_password(),
                **public_network_settings(admin_info),
            },
            status=status.HTTP_200_OK,
        )
    except Exception as e:
        return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(["POST"])
def update_admin_username(request):
    try:
        new_username = request.data.get("new_username")
        if not new_username:
            log_action(
                user=request.user,
                action_type="Hata (Kullanıcı Adı Güncelleme)",
                message=f"Yönetici {request.user.username}, kullanıcı adını boş bırakarak güncellemeye çalıştı.",
            )
            return Response(
                {"error": "Yeni kullanıcı adı boş olamaz."}, status=status.HTTP_400_BAD_REQUEST
            )
        admin_info, created = AdminUserInfo.objects.get_or_create(pk=1)
        old_username = admin_info.username
        if admin_info.has_password():
            current_password = request.data.get("current_password")
            if current_password:
                if not admin_info.check_password(current_password):
                    log_action(
                        user=request.user,
                        action_type="Hata (Kullanıcı Adı Güncelleme)",
                        message=f"Yönetici {request.user.username}, yanlış şifreyle kullanıcı adını güncellemeye çalıştı.",
                    )
                    return Response(
                        {"error": "Mevcut şifre yanlış."}, status=status.HTTP_401_UNAUTHORIZED
                    )
        if AdminUserInfo.objects.exclude(id=admin_info.id).filter(username=new_username).exists():
            log_action(
                user=request.user,
                action_type="Hata (Kullanıcı Adı Güncelleme)",
                message=f"Yönetici {request.user.username}, zaten kullanılan bir kullanıcı adını ({new_username}) ayarlamaya çalıştı.",
            )
            return Response(
                {"error": "Bu kullanıcı adı zaten kullanılıyor."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        admin_info.username = new_username
        admin_info.save(update_fields=["username"])
        log_action(
            user=request.user,
            action_type="Kullanıcı Adı Güncelleme",
            message=f"Yönetici {request.user.username}, admin kullanıcı adını '{old_username}'den '{new_username}'e güncelledi.",
        )
        return Response(
            {"message": "Kullanıcı adı başarıyla güncellendi."}, status=status.HTTP_200_OK
        )
    except Exception as e:
        log_action(
            user=request.user,
            action_type="Hata (Kullanıcı Adı Güncelleme)",
            message=f"Yönetici {request.user.username}, admin kullanıcı adını güncellerken bir hata oluştu: {str(e)}",
        )
        return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(["POST"])
def set_admin_password(request):
    try:
        new_password = request.data.get("new_password")
        admin_info, created = AdminUserInfo.objects.get_or_create(pk=1)
        if admin_info.has_password():
            current_password = request.data.get("current_password")
            if not current_password:
                log_action(
                    user=request.user,
                    action_type="Hata (Şifre Güncelleme)",
                    message=f"Yönetici {request.user.username}, mevcut şifreyi girmeden şifre değiştirmeye çalıştı.",
                )
                return Response(
                    {"error": "Şifreyi değiştirmek için mevcut şifrenizi girmeniz gerekiyor."},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            if not admin_info.check_password(current_password):
                log_action(
                    user=request.user,
                    action_type="Hata (Şifre Güncelleme)",
                    message=f"Yönetici {request.user.username}, yanlış mevcut şifreyle şifresini değiştirmeye çalıştı.",
                )
                return Response(
                    {"error": "Mevcut şifre yanlış."}, status=status.HTTP_401_UNAUTHORIZED
                )
        if not new_password:
            log_action(
                user=request.user,
                action_type="Hata (Şifre Güncelleme)",
                message=f"Yönetici {request.user.username}, yeni şifreyi boş bırakarak ayarlamaya çalıştı.",
            )
            return Response({"error": "Yeni şifre boş olamaz."}, status=status.HTTP_400_BAD_REQUEST)
        action_message = (
            "Admin şifresi başarıyla ayarlandı."
            if created or not admin_info.has_password()
            else "Admin şifresi başarıyla güncellendi."
        )
        action_type = (
            "Şifre Ayarlandı" if created or not admin_info.has_password() else "Şifre Güncellendi"
        )
        admin_info.set_password(new_password)
        log_action(
            user=request.user,
            action_type=action_type,
            message=f"Yönetici {request.user.username}, {action_message.lower()}",
        )
        return Response(
            {"message": "Şifre başarıyla ayarlandı/güncellendi."}, status=status.HTTP_200_OK
        )
    except Exception as e:
        log_action(
            user=request.user,
            action_type="Hata (Şifre Güncelleme)",
            message=f"Yönetici {request.user.username}, şifreyi ayarlarken/değiştirirken bir hata oluştu: {str(e)}",
        )
        return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(["POST"])
def remove_admin_password(request):
    try:
        admin_info, created = AdminUserInfo.objects.get_or_create(pk=1)
        if not admin_info.has_password():
            log_action(
                user=request.user,
                action_type="Hata (Şifre Kaldırma)",
                message=f"Yönetici {request.user.username}, zaten şifresi olmayan bir hesaptan şifre kaldırmaya çalıştı.",
            )
            return Response(
                {"message": "Zaten ayarlanmış bir şifre yok."}, status=status.HTTP_200_OK
            )
        current_password = request.data.get("current_password")
        if not current_password:
            log_action(
                user=request.user,
                action_type="Hata (Şifre Kaldırma)",
                message=f"Yönetici {request.user.username}, şifreyi girmeden kaldırmaya çalıştı.",
            )
            return Response(
                {"error": "Şifreyi kaldırmak için mevcut şifrenizi girmeniz gerekiyor."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if not admin_info.check_password(current_password):
            log_action(
                user=request.user,
                action_type="Hata (Şifre Kaldırma)",
                message=f"Yönetici {request.user.username}, yanlış şifreyle şifreyi kaldırmaya çalıştı.",
            )
            return Response({"error": "Mevcut şifre yanlış."}, status=status.HTTP_401_UNAUTHORIZED)
        admin_info.remove_password()
        log_action(
            user=request.user,
            action_type="Şifre Kaldırıldı",
            message=f"Yönetici {request.user.username}, admin şifresini başarıyla kaldırdı.",
        )
        return Response({"message": "Şifre başarıyla kaldırıldı."}, status=status.HTTP_200_OK)
    except Exception as e:
        log_action(
            user=request.user,
            action_type="Hata (Şifre Kaldırma)",
            message=f"Yönetici {request.user.username}, şifreyi kaldırırken bir hata oluştu: {str(e)}",
        )
        return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


def profile_page(request):
    return render(request, "authentication/profile_and_ayarlar.html")
