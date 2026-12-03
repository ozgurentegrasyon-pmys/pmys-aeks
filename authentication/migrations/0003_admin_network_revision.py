from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("authentication", "0002_pending_pmys_device_id_user_pmys_device_id")]
    operations = [
        migrations.AddField(
            model_name="adminuserinfo",
            name="network_revision",
            field=models.PositiveBigIntegerField(default=0),
        ),
    ]
