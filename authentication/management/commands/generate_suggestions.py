from datetime import timedelta

from django.core.management.base import BaseCommand
from django.db import transaction
from django.utils import timezone

from authentication.models import Suggestion, Threat, User


MANAGED = {
    "admin_privileges",
    "certificate_issue",
    "threat_unresolved",
    "quarantine_issue",
    "inactive_device",
}


def recommendations(device, threats, cutoff):
    name = device.hostname or device.mac_address
    if device.role in (1, 2) and (
        device.status in ("threat_detected", "integrity_compromised") or threats
    ):
        yield "admin_privileges", f"{name} için erişim yetkilerini gözden geçirin."
    if (
        not device.device_unique_id_509X_gercerligi
        or device.certificate_revocation_status != "valid"
    ):
        yield (
            "certificate_issue",
            f"{name} cihazının sertifikası doğrulanamadı. Sertifikanın geçerliliğini kontrol edin.",
        )
    if threats:
        other = f" Bu cihaza ait {len(threats)} açık kayıt var." if len(threats) > 1 else ""
        yield "threat_unresolved", f"{name} · {threats[0]}{other}"
    if device.role == 5:
        yield (
            "quarantine_issue",
            f"{name} karantinada. Erişim vermeden önce açık olayları kontrol edin.",
        )
    elif device.last_seen and device.last_seen < cutoff:
        yield (
            "inactive_device",
            f"{name} 90 günden uzun süredir bağlantı kurmadı. Cihazın hâlâ kullanıldığını doğrulayın.",
        )


@transaction.atomic
def refresh_suggestions():
    cutoff = timezone.now() - timedelta(days=90)
    devices = list(User.objects.select_for_update().order_by("pk"))
    incidents = {}
    latest_incident = {}
    for device_id, reason, detected_at in (
        Threat.objects.filter(user__isnull=False, is_resolved=False)
        .order_by("-detected_at", "-pk")
        .values_list("user_id", "threat_reason", "detected_at")
    ):
        latest_incident.setdefault(device_id, detected_at)
        incidents.setdefault(device_id, []).append(reason)
    existing = {}
    stale = []
    for item in (
        Suggestion.objects.select_for_update()
        .filter(suggestion_type__in=MANAGED, user__isnull=False)
        .order_by("-created_at", "-pk")
    ):
        key = (item.user_id, item.suggestion_type)
        if key not in existing:
            existing[key] = item
        else:
            stale.append(item.pk)
    count = 0
    for device in devices:
        for kind, text in recommendations(device, incidents.get(device.pk), cutoff):
            item = existing.pop((device.pk, kind), None)
            if (
                item
                and kind in {"threat_unresolved", "admin_privileges"}
                and device.pk in latest_incident
                and latest_incident[device.pk] > item.created_at
            ):
                stale.append(item.pk)
                item = None
            if not item:
                Suggestion.objects.create(
                    user=device,
                    mac_address=device.mac_address,
                    suggestion_type=kind,
                    suggestion_text=text,
                )
                count += 1
            elif item.suggestion_text != text or item.mac_address != device.mac_address:
                item.mac_address = device.mac_address
                item.suggestion_text = text
                item.is_dismissed = False
                item.save(update_fields=["mac_address", "suggestion_text", "is_dismissed"])
    stale.extend(row.pk for row in existing.values())
    Suggestion.objects.filter(pk__in=stale).delete()
    return count


class Command(BaseCommand):
    help = "Açık olayları ve cihaz durumlarını inceleyip yönetici önerilerini günceller."

    def handle(self, *args, **options):
        count = refresh_suggestions()
        self.stdout.write(self.style.SUCCESS(f"Öneriler güncellendi. Yeni öneri sayısı {count}."))
