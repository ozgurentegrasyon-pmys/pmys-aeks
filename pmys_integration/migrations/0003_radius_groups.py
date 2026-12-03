from django.db import migrations, models


def seed_groups(apps, schema_editor):
    reply = apps.get_model("pmys_integration", "RadGroupReply")
    for name, vlan in (("MGMT", 13), ("PERSONEL", 10), ("MISAFIR", 11), ("IOT", 12), ("KARAN", 20)):
        for attribute, value in (
            ("Tunnel-Type", "VLAN"),
            ("Tunnel-Medium-Type", "IEEE-802"),
            ("Tunnel-Private-Group-Id", str(vlan)),
        ):
            reply.objects.get_or_create(
                groupname=name, attribute=attribute, defaults={"op": ":=", "value": value}
            )


class Migration(migrations.Migration):
    dependencies = [("pmys_integration", "0002_radcheck_radgroupreply_radusergroup")]
    operations = [
        migrations.AlterField(
            model_name="radusergroup",
            name="priority",
            field=models.IntegerField(default=1, db_default=1),
        ),
        migrations.RunPython(seed_groups, migrations.RunPython.noop),
    ]
