from django.db.models.signals import post_save
from django.dispatch import receiver

from .models.base import Pending
from .models.notification_tablo import Notification
from .models.oneri_tablo import Suggestion
from .models.tehdit_tablo import Threat


@receiver(post_save, sender=Pending)
def handle_pending_save(sender, instance, created, **kwargs):
    if kwargs.get("raw"):
        return
    if instance.status == "approved":
        kind, message = "device_approved", f"{instance.hostname} cihazının kaydı onaylandı."
    elif instance.status in {"denied", "rejected"}:
        kind, message = "device_denied", f"{instance.hostname} cihazının kaydı reddedildi."
    elif created:
        kind = "new_device"
        message = f"{instance.hostname} ({instance.mac_address}) için yeni bir kayıt isteği var."
    else:
        return
    if not Notification.objects.filter(type=kind, pending_device=instance).exists():
        Notification.objects.create(type=kind, message=message, pending_device=instance)


@receiver(post_save, sender=Threat)
def handle_threat_save(sender, instance, created, **kwargs):
    if created:
        Notification.objects.create(
            type="threat_detected",
            message=f"Tehdit algılandı! '{instance.mac_address}' adresli cihazda: {instance.threat_reason}",
            threat=instance,
        )


@receiver(post_save, sender=Suggestion)
def handle_suggestion_save(sender, instance, created, **kwargs):
    if created:
        Notification.objects.create(
            type="new_suggestion",
            message=f"Yeni yönetici önerisi: {instance.suggestion_text[:50]}...",
            suggestion=instance,
        )
