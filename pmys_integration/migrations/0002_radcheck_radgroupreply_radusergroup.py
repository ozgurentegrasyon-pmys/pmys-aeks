from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("pmys_integration", "0001_initial"),
    ]

    operations = [
        migrations.CreateModel(
            name="RadCheck",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("username", models.CharField(db_index=True, max_length=64)),
                ("attribute", models.CharField(max_length=64)),
                ("op", models.CharField(default="==", max_length=2)),
                ("value", models.CharField(max_length=253)),
            ],
            options={
                "db_table": "radcheck",
            },
        ),
        migrations.CreateModel(
            name="RadGroupReply",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("groupname", models.CharField(db_index=True, max_length=64)),
                ("attribute", models.CharField(max_length=64)),
                ("op", models.CharField(default=":=", max_length=2)),
                ("value", models.CharField(max_length=253)),
            ],
            options={
                "db_table": "radgroupreply",
            },
        ),
        migrations.CreateModel(
            name="RadUserGroup",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("username", models.CharField(db_index=True, max_length=64)),
                ("groupname", models.CharField(max_length=64)),
                ("priority", models.IntegerField(default=1)),
            ],
            options={
                "db_table": "radusergroup",
            },
        ),
    ]
