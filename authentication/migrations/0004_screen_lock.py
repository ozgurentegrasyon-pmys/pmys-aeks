from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("authentication", "0003_admin_network_revision")]
    operations = [
        migrations.CreateModel(
            name="ScreenLock",
            fields=[
                ("session_key", models.CharField(max_length=64, primary_key=True, serialize=False)),
                ("locked_at", models.DateTimeField(auto_now_add=True, db_index=True)),
            ],
        ),
    ]
