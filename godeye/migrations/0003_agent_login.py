from tortoise import migrations
from tortoise.migrations import operations as ops
from sillo.record.fields import CreatedAtField, SoftDeleteField, UpdatedAtField
from tortoise.fields.base import OnDelete
from tortoise import fields

class Migration(migrations.Migration):
    dependencies = [('models', '0002_audit')]

    initial = False

    operations = [
        ops.CreateModel(
            name='AgentAccessToken',
            fields=[
                ('id', fields.IntField(generated=True, primary_key=True, unique=True, db_index=True)),
                ('created_at', CreatedAtField()),
                ('updated_at', UpdatedAtField()),
                ('deleted_at', SoftDeleteField(null=True)),
                ('agent', fields.ForeignKeyField('models.Agent', source_field='agent_id', db_constraint=True, to_field='id', related_name='access_tokens', on_delete=OnDelete.CASCADE)),
                ('token_id', fields.CharField(unique=True, description='The public part of the token, used to find the record before the hash is checked', max_length=32)),
                ('token_hash', fields.CharField(description="HMAC-SHA256 of the whole token under the server's pepper, the token itself is never stored", max_length=128)),
                ('expires_at', fields.DatetimeField(db_index=True, auto_now=False, auto_now_add=False)),
                ('revoked_at', fields.DatetimeField(null=True, auto_now=False, auto_now_add=False)),
                ('last_used_at', fields.DatetimeField(null=True, auto_now=False, auto_now_add=False)),
                ('client_ip', fields.CharField(null=True, description='Where the sign-in came from', max_length=64)),
            ],
            options={'table': 'agent_access_tokens', 'app': 'models', 'pk_attr': 'id', 'table_description': "A read token issued by signing in with an agent's username and password. It reads that one agent's data, nothing else."},
            bases=['Model'],
        ),
        ops.AddField(
            model_name='Agent',
            name='login_failures',
            field=fields.IntField(default=0, db_default=0, description='Wrong passwords in a row, and reaching the limit locks sign-in for a while'),
        ),
        ops.AddField(
            model_name='Agent',
            name='login_locked_until',
            field=fields.DatetimeField(null=True, auto_now=False, auto_now_add=False),
        ),
        ops.AddField(
            model_name='Agent',
            name='password_hash',
            field=fields.CharField(null=True, description='bcrypt hash of the password. The password itself is never stored or returned', max_length=255),
        ),
        ops.AddField(
            model_name='Agent',
            name='password_set_at',
            field=fields.DatetimeField(null=True, auto_now=False, auto_now_add=False),
        ),
        ops.AddField(
            model_name='Agent',
            name='username',
            field=fields.CharField(null=True, unique=True, description="Sign-in for clients that read this agent's data (never the agent itself, which uses its key). Lower case, unique.", max_length=64),
        ),
    ]
