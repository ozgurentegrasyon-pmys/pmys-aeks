from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("pmys_integration", "0003_radius_groups")]
    operations = [
        migrations.AddField(
            model_name="taskreceipt",
            name="result_digest",
            field=models.CharField(editable=False, max_length=64, null=True),
        ),
    ]
