from django.db.models.signals import post_save
from django.dispatch import receiver
from .models.base import Pending
from .models.tehdit_tablo import Threat
from .models.notification_tablo import Notification
from .models.oneri_tablo import Suggestion


@receiver(post_save, sender=Pending)
def handle_pending_save(sender, instance, created, **kwargs):
    if created:
        Notification.objects.create(
            type="new_device",
            message=f"Yeni cihaz İsteiği geldi: '{instance.hostname}' (MAC: {instance.mac_address})",
            pending_device=instance,
        )
    elif instance.status == "approved":
        Notification.objects.create(
            type="device_approved",
            message=f"Cihaz onaylandı: '{instance.hostname}' sisteme eklendi.",
            pending_device=instance,
        )
    elif instance.status == "denied":
        Notification.objects.create(
            type="device_denied",
            message=f"Cihaz reddedildi: '{instance.hostname}' adlı cihazın erişimi engellendi.",
            pending_device=instance,
        )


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
