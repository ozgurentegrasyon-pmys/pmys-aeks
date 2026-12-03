from authentication.models.LogEntry_tablo import LogYonetimi
from django.contrib.contenttypes.models import ContentType
from django.contrib.auth.models import AnonymousUser


def log_action(user=None, action_type="", message="", related_object=None):
    content_type = None
    object_id = None
    if related_object:
        content_type = ContentType.objects.get_for_model(related_object)
        object_id = related_object.pk
    valid_user = None
    if user and (not isinstance(user, AnonymousUser)) and hasattr(user, "pk"):
        valid_user = user
    LogYonetimi.objects.create(
        user=valid_user,
        action_type=action_type,
        message=message,
        content_type=content_type,
        object_id=object_id,
    )
