from django.core.management.base import BaseCommand
from django.db.models import Q
from authentication.models import User, Threat, Suggestion
from django.utils import timezone
from datetime import timedelta
import logging

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Automatically generates and updates security suggestions for the admin dashboard."

    def handle(self, *args, **options):
        self.stdout.write(self.style.SUCCESS("Generating and updating suggestions..."))
        try:
            existing_suggestions = set(
                Suggestion.objects.filter(is_dismissed=False).values_list(
                    "suggestion_type", "user__id", "mac_address"
                )
            )
            new_suggestions_to_create = []
            current_valid_suggestions = set()
            admin_threats = User.objects.filter(
                Q(registered_at__isnull=False),
                Q(role__in=[1, 2, 6]),
                Q(status__in=["threat_detected", "integrity_compromised"]),
            )
            for device in admin_threats:
                suggestion_data = {
                    "user": device,
                    "mac_address": device.mac_address,
                    "suggestion_type": "admin_privileges",
                    "suggestion_text": f"Yüksek yetkiye sahip **{device.hostname}** cihazında güvenlik ihlali algılandı. ({device.get_role_display()}) rolünü kontrol edin ve karantinaya alın.",
                }
                suggestion_tuple = ("admin_privileges", device.id, device.mac_address)
                if suggestion_tuple not in existing_suggestions:
                    new_suggestions_to_create.append(Suggestion(**suggestion_data))
                current_valid_suggestions.add(suggestion_tuple)
            cert_issues = User.objects.filter(
                Q(registered_at__isnull=False), device_unique_id_509X_gercerligi=False
            )
            for device in cert_issues:
                suggestion_data = {
                    "user": device,
                    "mac_address": device.mac_address,
                    "suggestion_type": "certificate_issue",
                    "suggestion_text": f"**{device.hostname}** cihazının sertifikası doğrulanamadı. Sertifika geçerliliğini kontrol edin.",
                }
                suggestion_tuple = ("certificate_issue", device.id, device.mac_address)
                if suggestion_tuple not in existing_suggestions:
                    new_suggestions_to_create.append(Suggestion(**suggestion_data))
                current_valid_suggestions.add(suggestion_tuple)
            unresolved_threats = Threat.objects.filter(is_resolved=False)
            for threat in unresolved_threats:
                if threat.user and threat.user.registered_at:
                    suggestion_data = {
                        "user": threat.user,
                        "mac_address": threat.mac_address,
                        "suggestion_type": "threat_unresolved",
                        "suggestion_text": f"**{threat.user.hostname}** cihazında çözülmemiş bir tehdit var: **{threat.threat_reason}**. Sorunu çözün ve tehdidi kapatın.",
                    }
                    suggestion_tuple = ("threat_unresolved", threat.user.id, threat.mac_address)
                    if suggestion_tuple not in existing_suggestions:
                        new_suggestions_to_create.append(Suggestion(**suggestion_data))
                    current_valid_suggestions.add(suggestion_tuple)
            quarantined_devices = User.objects.filter(Q(registered_at__isnull=False), Q(role=5))
            for device in quarantined_devices:
                suggestion_data = {
                    "user": device,
                    "mac_address": device.mac_address,
                    "suggestion_type": "quarantine_issue",
                    "suggestion_text": f"**{device.hostname}** cihazı karantinada. Sorun çözüldüyse normal bir role atayın.",
                }
                suggestion_tuple = ("quarantine_issue", device.id, device.mac_address)
                if suggestion_tuple not in existing_suggestions:
                    new_suggestions_to_create.append(Suggestion(**suggestion_data))
                current_valid_suggestions.add(suggestion_tuple)
            inactive_threshold = timezone.now() - timedelta(days=90)
            inactive_devices = User.objects.filter(
                Q(registered_at__isnull=False),
                Q(last_seen__isnull=False) & Q(last_seen__lt=inactive_threshold),
            ).exclude(role=5)
            for device in inactive_devices:
                suggestion_data = {
                    "user": device,
                    "mac_address": device.mac_address,
                    "suggestion_type": "inactive_device",
                    "suggestion_text": f"**{device.hostname}** cihazı 90 günden uzun süredir ağa bağlanmadı. Artık kullanılmıyorsa kaydını silmeyi düşünebilirsiniz.",
                }
                suggestion_tuple = ("inactive_device", device.id, device.mac_address)
                if suggestion_tuple not in existing_suggestions:
                    new_suggestions_to_create.append(Suggestion(**suggestion_data))
                current_valid_suggestions.add(suggestion_tuple)
            if new_suggestions_to_create:
                Suggestion.objects.bulk_create(new_suggestions_to_create)
                self.stdout.write(
                    self.style.SUCCESS(f"Added {len(new_suggestions_to_create)} new suggestions.")
                )
            suggestions_to_delete = Suggestion.objects.filter(is_dismissed=False)
            for suggestion in suggestions_to_delete:
                suggestion_tuple = (
                    suggestion.suggestion_type,
                    suggestion.user.id if suggestion.user else None,
                    suggestion.mac_address,
                )
                if suggestion_tuple not in current_valid_suggestions:
                    suggestion.delete()
            self.stdout.write(self.style.SUCCESS("Suggestions updated successfully."))
        except Exception as e:
            self.stderr.write(self.style.ERROR(f"Error generating suggestions: {e}"))
            logger.error(f"Error in generate_suggestions: {e}", exc_info=True)
