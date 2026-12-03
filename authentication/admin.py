from django.contrib import admin
from .models.auth_user import AuthenticationUser


@admin.register(AuthenticationUser)
class AuthenticationUserAdmin(admin.ModelAdmin):
    list_display = ("device_unique_id", "certificate_revocation_status", "last_seen")
    search_fields = ("device_unique_id",)
    list_filter = ("certificate_revocation_status",)
