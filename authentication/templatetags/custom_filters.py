from django import template
from django.utils.html import format_html, format_html_join
import json

register = template.Library()


@register.filter
def butunluk_status_renk(value):
    if value == "ok":
        return "success"
    elif value == "compromised":
        return "danger"
    return "secondary"


@register.filter
def butunluk_status_yazi(value):
    if value == "ok":
        return "Bütünlük Tamam"
    elif value == "compromised":
        return "İhlal Edildi"
    return "Bilinmiyor"


@register.filter(name="json_prettify")
def json_prettify(value, arg=2):
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (TypeError, json.JSONDecodeError):
            return value
    return json.dumps(value, indent=arg, ensure_ascii=False)


@register.filter
def format_posture_result(result_data):
    if isinstance(result_data, str):
        try:
            result_data = json.loads(result_data)
        except (ValueError, TypeError):
            return "Sonuç verisi okunamadı."
    if not isinstance(result_data, dict):
        return "Sonuç verisi okunamadı."
    status = result_data.get("status")
    data = result_data.get("data")
    if status == "success" and isinstance(data, dict) and "os_name" in data:
        name = data.get("os_name") or "Bilinmiyor"
        version = data.get("version") or data.get("version_id")
        if version:
            return format_html("<strong>{}</strong> {}", name, version)
        return format_html("<strong>{}</strong>", name)
    if status == "active":
        return format_html('<strong class="text-success">{}</strong>', "Etkin")
    if status == "inactive":
        return format_html('<strong class="text-danger">{}</strong>', "Etkin değil")
    tone, label = {
        "success": ("success", "Başarılı"),
        "installed": ("success", "Kurulu"),
        "not_found": ("warning", "Bulunamadı"),
    }.get(str(status), ("secondary", "Durum"))
    return format_html(
        '<span class="text-{}">{}:</span> {}',
        tone,
        label,
        result_data.get("message") or "Açıklama yok.",
    )


@register.filter
def suggestion_text(value):
    fragments = str(value or "").split("**")
    return format_html_join(
        "",
        "{}",
        (
            (
                format_html("<strong>{}</strong>", text)
                if i % 2 and i < len(fragments) - 1
                else text,
            )
            for i, text in enumerate(fragments)
        ),
    )
