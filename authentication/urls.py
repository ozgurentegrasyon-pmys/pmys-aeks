from django.urls import path
from authentication.views.radius_api import server_certificate
from authentication.views.suggestions import oneri_paneli
from authentication.views.pending import pending_list_view
from authentication.views.bilgi_info import bilgi_info_view
from authentication.views.all_devices import all_devices_view
from authentication.views.forum_auth_yetki import forum_auth_yetki
from authentication.views.online_devices import online_devices_view
from authentication.views.agent_management_api import register_agent
from authentication.views.anonymous_devices import anonymous_devices_view
from authentication.views.log_olay_yonetimi import log_olay_yonetimi_view
from authentication.views.butunluk_ihlal_analiz import butunluk_ihlal_analiz_view
from authentication.views.dashboard import dashboard_view, add_todo, delete_todo, update_todo
from authentication.views.admin_actions_api import approve_pending_device, reject_pending_device
from authentication.views.tehditler_analiz import tehdit_analiz_view, resolve_threat, archive_threat
from authentication.views.device_posturing import (
    device_posturing_view,
    send_query_to_agent,
    delete_posture_result,
)
from authentication.views.devices import (
    device_list_view,
    device_create_view,
    device_edit_view,
    device_delete_view,
)
from authentication.views.screen_lock import (
    lock_screen_view,
    start_lock,
    unlock_screen_view,
    screen_lock_status_view,
)
from authentication.views.butunluk_ihlali_api import (
    butunluk_ihlali_analiz,
    resolve_integrity_threat,
    delete_integrity_threat,
)
from authentication.views.ag_tarama_sis import (
    ag_tarama_sistem_view_1,
    ag_tarama_sistem_view_2,
    manage_target_networks,
    delete_target_network,
)
from authentication.views.notifications import (
    get_notifications,
    mark_notifications_as_read,
    get_unread_notification_count,
    get_new_notifications,
)
from authentication.views.network_settings import network_settings
from authentication.views.profile_and_ayarlar import (
    get_admin_info,
    update_admin_username,
    set_admin_password,
    remove_admin_password,
    profile_page,
)

urlpatterns = [
    path("pending/", pending_list_view, name="pending_list"),
    path("forum_auth_yetki/", forum_auth_yetki, name="forum_yetki_new"),
    path("devices/all/", all_devices_view, name="all_devices"),
    path("devices/online/", online_devices_view, name="online_devices"),
    path("devices/anonymous/", anonymous_devices_view, name="anonymous_devices"),
    path("bilgi/", bilgi_info_view, name="bilgi_info"),
    path("log_yonetimi/", log_olay_yonetimi_view, name="log_olay_yonetimi"),
    path("suggestions/", oneri_paneli, name="suggestions"),
    path("api/register-agent/", register_agent, name="register_agent"),
    path("network-scan/", ag_tarama_sistem_view_1, name="ag_tarama_sistem"),
    path("api/network-scan-trigger/", ag_tarama_sistem_view_2, name="ag_tarama_sistem_trigger"),
    path("api/target-networks/", manage_target_networks, name="manage_target_networks"),
    path(
        "api/target-networks/delete/<int:network_id>/",
        delete_target_network,
        name="delete_target_network",
    ),
    path(
        "api/approve-device/<int:pending_id>/",
        approve_pending_device,
        name="approve_pending_device",
    ),
    path(
        "api/reject-device/<int:pending_id>/", reject_pending_device, name="reject_pending_device"
    ),
    path("tehdit_analiz/", tehdit_analiz_view, name="tehditler_analiz"),
    path("api/resolve-threat/<int:threat_id>/", resolve_threat, name="resolve_threat"),
    path("api/archive-threat/<int:threat_id>/", archive_threat, name="archive_threat"),
    path("device-posturing/", device_posturing_view, name="device_posturing"),
    path("api/send-query-to-agent/", send_query_to_agent, name="send_query_to_agent"),
    path(
        "api/posture-results/delete/<int:result_id>/",
        delete_posture_result,
        name="delete_posture_result",
    ),
    path("devices/", device_list_view, name="device_list"),
    path("devices/add/", device_create_view, name="device_create"),
    path("devices/edit/<int:device_id>/", device_edit_view, name="device_edit"),
    path("devices/delete/<int:device_id>/", device_delete_view, name="device_delete"),
    path("", dashboard_view, name="dashboard"),
    path("add-todo/", add_todo, name="add_todo"),
    path("delete-todo/<int:todo_id>/", delete_todo, name="delete_todo"),
    path("update-todo/<int:todo_id>/", update_todo, name="update_todo"),
    path("notifications/", get_notifications, name="notifications"),
    path(
        "notifications/mark_as_read/", mark_notifications_as_read, name="mark_notifications_as_read"
    ),
    path("api/notifications/count/", get_unread_notification_count, name="api_notification_count"),
    path("api/notifications/get_new/", get_new_notifications, name="api_get_new_notifications"),
    path("butunluk-ihlal-analiz/", butunluk_ihlal_analiz_view, name="butunluk_ihlal_analiz"),
    path("api/butunluk-ihlali/", butunluk_ihlali_analiz, name="butunluk_ihlali_analiz"),
    path(
        "api/butunluk/resolve/<int:threat_id>/",
        resolve_integrity_threat,
        name="resolve_integrity_threat",
    ),
    path(
        "api/butunluk/delete/<int:threat_id>/",
        delete_integrity_threat,
        name="delete_integrity_threat",
    ),
    path("lock/", lock_screen_view, name="lock_screen"),
    path("lock/start/", start_lock, name="start_lock"),
    path("lock/unlock/", unlock_screen_view, name="unlock_screen"),
    path("lock/status/", screen_lock_status_view, name="screen_lock_status"),
    path("profile/", profile_page, name="profile_page"),
    path("api/admin/profile/", get_admin_info, name="get_admin_info"),
    path("api/admin/profile/update-username/", update_admin_username, name="update_admin_username"),
    path("api/admin/profile/set-password/", set_admin_password, name="set_admin_password"),
    path("api/admin/profile/remove-password/", remove_admin_password, name="remove_admin_password"),
    path("api/admin/settings/network/", network_settings, name="update_admin_settings"),
    path("api/radius/server-ca/", server_certificate, name="server_certificate"),
]
