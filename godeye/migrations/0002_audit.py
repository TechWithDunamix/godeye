from tortoise import migrations
from tortoise.migrations import operations as ops
import functools
from json import dumps, loads
from tortoise import fields
from tortoise.indexes import Index

class Migration(migrations.Migration):
    dependencies = [('models', '0001_initial')]

    initial = False

    operations = [
        ops.CreateModel(
            name='AuditEntry',
            fields=[
                ('id', fields.BigIntField(generated=True, primary_key=True, unique=True, db_index=True)),
                ('agent_id', fields.CharField(db_index=True, description='Not a foreign key, so the record of a deleted agent stays', max_length=32)),
                ('at', fields.DatetimeField(db_index=True, auto_now=False, auto_now_add=False)),
                ('actor', fields.CharField(description='"management token 1", or "agent" for the agent\'s own milestones', max_length=64)),
                ('client_ip', fields.CharField(null=True, max_length=64)),
                ('topic', fields.CharField(description='agent, key or status', max_length=32)),
                ('action', fields.CharField(description='created, updated, activated, disabled, enabled, revoked, key_rotated, deleted', max_length=32)),
                ('details', fields.JSONField(default=dict, description='What changed, never a key or token', encoder=functools.partial(dumps, separators=(',', ':')), decoder=loads)),
            ],
            options={'table': 'audit_entries', 'app': 'models', 'indexes': [Index(fields=['agent_id', 'at'])], 'pk_attr': 'id', 'table_description': 'One change to an agent. Never holds a key or a token, only which management token acted (by its position).'},
            bases=['Model'],
        ),
    ]
