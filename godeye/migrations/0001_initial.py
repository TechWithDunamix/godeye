from tortoise import migrations
from tortoise.migrations import operations as ops
import functools
from godeye.models.agents import AgentStatus
from json import dumps, loads
from sillo.record.fields import CreatedAtField, SoftDeleteField, UpdatedAtField
from tortoise.fields.base import OnDelete
from tortoise import fields
from tortoise.indexes import Index


class Migration(migrations.Migration):
    initial = True

    operations = [
        ops.CreateModel(
            name="Agent",
            fields=[
                ("created_at", CreatedAtField()),
                ("updated_at", UpdatedAtField()),
                ("deleted_at", SoftDeleteField(null=True)),
                ("id", fields.CharField(primary_key=True, unique=True, db_index=True, max_length=32)),
                ("name", fields.CharField(max_length=200)),
                (
                    "external_reference",
                    fields.CharField(
                        null=True,
                        db_index=True,
                        description="Nobus's own identifier for the deployment, opaque to GodEye",
                        max_length=200,
                    ),
                ),
                (
                    "metadata",
                    fields.JSONField(
                        default=dict, encoder=functools.partial(dumps, separators=(",", ":")), decoder=loads
                    ),
                ),
                (
                    "status",
                    fields.CharEnumField(
                        default=AgentStatus.PENDING,
                        db_index=True,
                        description="PENDING: pending\nACTIVE: active\nDISABLED: disabled\nREVOKED: revoked",
                        enum_type=AgentStatus,
                        max_length=16,
                    ),
                ),
                (
                    "version",
                    fields.CharField(
                        null=True, description="Agent software version, as the agent reports it", max_length=64
                    ),
                ),
                ("hostname", fields.CharField(null=True, max_length=255)),
                ("last_heartbeat_at", fields.DatetimeField(null=True, auto_now=False, auto_now_add=False)),
                ("last_seen_at", fields.DatetimeField(null=True, db_index=True, auto_now=False, auto_now_add=False)),
                ("last_transmission_at", fields.DatetimeField(null=True, auto_now=False, auto_now_add=False)),
                (
                    "last_status",
                    fields.JSONField(
                        default=dict,
                        description="The agent's own view of itself from its latest heartbeat (queue sizes, collector states)",
                        encoder=functools.partial(dumps, separators=(",", ":")),
                        decoder=loads,
                    ),
                ),
                ("activated_at", fields.DatetimeField(null=True, auto_now=False, auto_now_add=False)),
                ("revoked_at", fields.DatetimeField(null=True, auto_now=False, auto_now_add=False)),
            ],
            options={"table": "agents", "app": "models", "pk_attr": "id"},
            bases=["Model"],
        ),
        ops.CreateModel(
            name="AgentCredential",
            fields=[
                ("id", fields.IntField(generated=True, primary_key=True, unique=True, db_index=True)),
                ("created_at", CreatedAtField()),
                ("updated_at", UpdatedAtField()),
                ("deleted_at", SoftDeleteField(null=True)),
                (
                    "agent",
                    fields.ForeignKeyField(
                        "models.Agent",
                        source_field="agent_id",
                        db_constraint=True,
                        to_field="id",
                        related_name="credentials",
                        on_delete=OnDelete.CASCADE,
                    ),
                ),
                (
                    "key_id",
                    fields.CharField(
                        unique=True,
                        description="The public part of the key, used to find the record before the hash is checked",
                        max_length=32,
                    ),
                ),
                (
                    "key_hash",
                    fields.CharField(
                        description="HMAC-SHA256 of the whole key under the server's pepper, the key itself is never stored",
                        max_length=128,
                    ),
                ),
                ("last_used_at", fields.DatetimeField(null=True, auto_now=False, auto_now_add=False)),
                ("expires_at", fields.DatetimeField(null=True, auto_now=False, auto_now_add=False)),
                ("revoked_at", fields.DatetimeField(null=True, db_index=True, auto_now=False, auto_now_add=False)),
            ],
            options={"table": "agent_credentials", "app": "models", "pk_attr": "id"},
            bases=["Model"],
        ),
        ops.CreateModel(
            name="Alert",
            fields=[
                ("id", fields.IntField(generated=True, primary_key=True, unique=True, db_index=True)),
                ("created_at", CreatedAtField()),
                ("updated_at", UpdatedAtField()),
                ("deleted_at", SoftDeleteField(null=True)),
                (
                    "agent",
                    fields.ForeignKeyField(
                        "models.Agent",
                        source_field="agent_id",
                        null=True,
                        db_constraint=True,
                        to_field="id",
                        related_name="alerts",
                        on_delete=OnDelete.CASCADE,
                    ),
                ),
                (
                    "rule",
                    fields.CharField(
                        db_index=True,
                        description="The rule that raised it (agent_offline, attack_spike, …), one open alert per agent and rule",
                        max_length=64,
                    ),
                ),
                ("severity", fields.CharField(description="info, warning or critical", max_length=16)),
                (
                    "status",
                    fields.CharField(default="open", db_index=True, description="open or resolved", max_length=16),
                ),
                ("title", fields.CharField(max_length=255)),
                (
                    "details",
                    fields.JSONField(
                        default=dict, encoder=functools.partial(dumps, separators=(",", ":")), decoder=loads
                    ),
                ),
                ("opened_at", fields.DatetimeField(auto_now=False, auto_now_add=False)),
                ("last_seen_at", fields.DatetimeField(auto_now=False, auto_now_add=False)),
                ("resolved_at", fields.DatetimeField(null=True, auto_now=False, auto_now_add=False)),
            ],
            options={
                "table": "alerts",
                "app": "models",
                "indexes": [Index(fields=["agent_id", "rule", "status"])],
                "pk_attr": "id",
            },
            bases=["Model"],
        ),
        ops.CreateModel(
            name="CollectionFailure",
            fields=[
                ("id", fields.IntField(generated=True, primary_key=True, unique=True, db_index=True)),
                ("created_at", CreatedAtField()),
                ("updated_at", UpdatedAtField()),
                ("deleted_at", SoftDeleteField(null=True)),
                (
                    "agent",
                    fields.ForeignKeyField(
                        "models.Agent",
                        source_field="agent_id",
                        db_constraint=True,
                        to_field="id",
                        related_name="collection_failures",
                        on_delete=OnDelete.CASCADE,
                    ),
                ),
                ("item_id", fields.CharField(max_length=64)),
                ("collector", fields.CharField(db_index=True, max_length=64)),
                ("occurred_at", fields.DatetimeField(auto_now=False, auto_now_add=False)),
                ("message", fields.TextField(unique=False)),
                (
                    "count",
                    fields.IntField(
                        default=1,
                        description="Failures folded into this one since the agent last reported (it reports a run of failures once)",
                    ),
                ),
            ],
            options={
                "table": "collection_failures",
                "app": "models",
                "unique_together": (("agent", "item_id"),),
                "indexes": [Index(fields=["agent_id", "occurred_at"])],
                "pk_attr": "id",
                "table_description": "A collector on the agent that could not collect (a scrape that failed, a log that can't be read).",
            },
            bases=["Model"],
        ),
        ops.CreateModel(
            name="HealthSnapshot",
            fields=[
                ("id", fields.IntField(generated=True, primary_key=True, unique=True, db_index=True)),
                ("created_at", CreatedAtField()),
                ("updated_at", UpdatedAtField()),
                ("deleted_at", SoftDeleteField(null=True)),
                (
                    "agent",
                    fields.ForeignKeyField(
                        "models.Agent",
                        source_field="agent_id",
                        db_constraint=True,
                        to_field="id",
                        related_name="health_snapshots",
                        on_delete=OnDelete.CASCADE,
                    ),
                ),
                ("item_id", fields.CharField(max_length=64)),
                ("sampled_at", fields.DatetimeField(auto_now=False, auto_now_add=False)),
                ("cpu_percent", fields.FloatField(null=True)),
                (
                    "load_average",
                    fields.JSONField(
                        default=list, encoder=functools.partial(dumps, separators=(",", ":")), decoder=loads
                    ),
                ),
                ("memory_total_bytes", fields.BigIntField(null=True)),
                ("memory_used_bytes", fields.BigIntField(null=True)),
                ("memory_percent", fields.FloatField(null=True)),
                (
                    "disks",
                    fields.JSONField(
                        default=list,
                        description="Per mount point: total, used and free bytes, and the used share",
                        encoder=functools.partial(dumps, separators=(",", ":")),
                        decoder=loads,
                    ),
                ),
                ("disk_free_min_bytes", fields.BigIntField(null=True)),
                ("disk_used_max_percent", fields.FloatField(null=True)),
                ("uptime_seconds", fields.FloatField(null=True)),
                (
                    "processes",
                    fields.JSONField(
                        default=dict,
                        description="agent, open-appsec and nginx: running or not",
                        encoder=functools.partial(dumps, separators=(",", ":")),
                        decoder=loads,
                    ),
                ),
                (
                    "queue",
                    fields.JSONField(
                        default=dict,
                        description="The agent's local queue: size, bytes, oldest item, dropped counts",
                        encoder=functools.partial(dumps, separators=(",", ":")),
                        decoder=loads,
                    ),
                ),
                (
                    "collectors",
                    fields.JSONField(
                        default=dict,
                        description="Each collector's last success and last failure",
                        encoder=functools.partial(dumps, separators=(",", ":")),
                        decoder=loads,
                    ),
                ),
                (
                    "connectivity",
                    fields.JSONField(
                        default=dict, encoder=functools.partial(dumps, separators=(",", ":")), decoder=loads
                    ),
                ),
            ],
            options={
                "table": "health_snapshots",
                "app": "models",
                "unique_together": (("agent", "item_id"),),
                "indexes": [Index(fields=["agent_id", "sampled_at"])],
                "pk_attr": "id",
                "table_description": "The server and the agent at one moment: resources, processes, queue and connectivity.",
            },
            bases=["Model"],
        ),
        ops.CreateModel(
            name="IngestBatch",
            fields=[
                ("id", fields.IntField(generated=True, primary_key=True, unique=True, db_index=True)),
                ("created_at", CreatedAtField()),
                ("updated_at", UpdatedAtField()),
                ("deleted_at", SoftDeleteField(null=True)),
                (
                    "agent",
                    fields.ForeignKeyField(
                        "models.Agent",
                        source_field="agent_id",
                        db_constraint=True,
                        to_field="id",
                        related_name="batches",
                        on_delete=OnDelete.CASCADE,
                    ),
                ),
                ("batch_id", fields.CharField(max_length=64)),
                ("received_at", fields.DatetimeField(db_index=True, auto_now=False, auto_now_add=False)),
                (
                    "counts",
                    fields.JSONField(
                        default=dict,
                        description="How many items of each kind the batch held, and how many were new",
                        encoder=functools.partial(dumps, separators=(",", ":")),
                        decoder=loads,
                    ),
                ),
                ("agent_version", fields.CharField(null=True, max_length=64)),
            ],
            options={
                "table": "ingest_batches",
                "app": "models",
                "unique_together": (("agent", "batch_id"),),
                "pk_attr": "id",
                "table_description": "A batch an agent delivered: what makes delivery idempotent, and the delivery history Nobus can read.",
            },
            bases=["Model"],
        ),
        ops.CreateModel(
            name="MetricRollup",
            fields=[
                ("id", fields.IntField(generated=True, primary_key=True, unique=True, db_index=True)),
                ("created_at", CreatedAtField()),
                ("updated_at", UpdatedAtField()),
                ("deleted_at", SoftDeleteField(null=True)),
                (
                    "agent",
                    fields.ForeignKeyField(
                        "models.Agent",
                        source_field="agent_id",
                        db_constraint=True,
                        to_field="id",
                        related_name="rollups",
                        on_delete=OnDelete.CASCADE,
                    ),
                ),
                ("name", fields.CharField(max_length=255)),
                ("bucket", fields.DatetimeField(auto_now=False, auto_now_add=False)),
                ("delta_sum", fields.FloatField(default=0, description="Sum of counter increases in the hour")),
                ("value_min", fields.FloatField(null=True)),
                ("value_max", fields.FloatField(null=True)),
                ("value_last", fields.FloatField(null=True)),
                ("value_sum", fields.FloatField(default=0)),
                ("samples", fields.IntField(default=0)),
            ],
            options={
                "table": "metric_rollups",
                "app": "models",
                "unique_together": (("agent", "name", "bucket"),),
                "indexes": [Index(fields=["name", "bucket"])],
                "pk_attr": "id",
                "table_description": "An hour of one metric on one agent, all its series together: what analytics read instead of raw samples.",
            },
            bases=["Model"],
        ),
        ops.CreateModel(
            name="MetricSeries",
            fields=[
                ("id", fields.IntField(generated=True, primary_key=True, unique=True, db_index=True)),
                ("created_at", CreatedAtField()),
                ("updated_at", UpdatedAtField()),
                ("deleted_at", SoftDeleteField(null=True)),
                (
                    "agent",
                    fields.ForeignKeyField(
                        "models.Agent",
                        source_field="agent_id",
                        db_constraint=True,
                        to_field="id",
                        related_name="series",
                        on_delete=OnDelete.CASCADE,
                    ),
                ),
                ("name", fields.CharField(db_index=True, max_length=255)),
                (
                    "labels",
                    fields.JSONField(
                        default=dict, encoder=functools.partial(dumps, separators=(",", ":")), decoder=loads
                    ),
                ),
                (
                    "labels_key",
                    fields.CharField(
                        description="SHA-1 of the sorted labels, so a series is found without comparing JSON",
                        max_length=40,
                    ),
                ),
                (
                    "metric_type",
                    fields.CharField(
                        default="untyped",
                        description="counter, gauge, histogram, summary, untyped (as the exposition declared it)",
                        max_length=16,
                    ),
                ),
                ("help", fields.TextField(default="", unique=False)),
                ("last_value", fields.FloatField(null=True)),
                ("last_sampled_at", fields.DatetimeField(null=True, auto_now=False, auto_now_add=False)),
                ("resets", fields.IntField(default=0, description="Times the counter went down (the WAF restarted)")),
            ],
            options={
                "table": "metric_series",
                "app": "models",
                "unique_together": (("agent", "name", "labels_key"),),
                "pk_attr": "id",
                "table_description": "One Prometheus series (a metric name with one set of labels) on one agent, with what its counter last read.",
            },
            bases=["Model"],
        ),
        ops.CreateModel(
            name="MetricSample",
            fields=[
                ("id", fields.IntField(generated=True, primary_key=True, unique=True, db_index=True)),
                ("created_at", CreatedAtField()),
                ("updated_at", UpdatedAtField()),
                ("deleted_at", SoftDeleteField(null=True)),
                (
                    "series",
                    fields.ForeignKeyField(
                        "models.MetricSeries",
                        source_field="series_id",
                        db_constraint=True,
                        to_field="id",
                        related_name="samples",
                        on_delete=OnDelete.CASCADE,
                    ),
                ),
                (
                    "agent",
                    fields.ForeignKeyField(
                        "models.Agent",
                        source_field="agent_id",
                        db_constraint=True,
                        to_field="id",
                        related_name="samples",
                        on_delete=OnDelete.CASCADE,
                    ),
                ),
                ("name", fields.CharField(max_length=255)),
                ("value", fields.FloatField()),
                (
                    "delta",
                    fields.FloatField(
                        null=True,
                        description="Increase since the previous sample (counters only), after a reset, the new value itself",
                    ),
                ),
                ("reset", fields.BooleanField(default=False)),
                ("sampled_at", fields.DatetimeField(auto_now=False, auto_now_add=False)),
            ],
            options={
                "table": "metric_samples",
                "app": "models",
                "unique_together": (("series", "sampled_at"),),
                "indexes": [Index(fields=["agent_id", "name", "sampled_at"])],
                "pk_attr": "id",
                "table_description": "A sample as scraped, with the increase since the previous one for counters.",
            },
            bases=["Model"],
        ),
        ops.CreateModel(
            name="NginxLog",
            fields=[
                ("id", fields.IntField(generated=True, primary_key=True, unique=True, db_index=True)),
                ("created_at", CreatedAtField()),
                ("updated_at", UpdatedAtField()),
                ("deleted_at", SoftDeleteField(null=True)),
                (
                    "agent",
                    fields.ForeignKeyField(
                        "models.Agent",
                        source_field="agent_id",
                        db_constraint=True,
                        to_field="id",
                        related_name="nginx_logs",
                        on_delete=OnDelete.CASCADE,
                    ),
                ),
                ("item_id", fields.CharField(max_length=64)),
                ("kind", fields.CharField(db_index=True, description="access or error", max_length=8)),
                ("occurred_at", fields.DatetimeField(auto_now=False, auto_now_add=False)),
                ("received_at", fields.DatetimeField(auto_now=False, auto_now_add=False)),
                ("vhost", fields.CharField(null=True, max_length=255)),
                ("remote_addr", fields.CharField(null=True, max_length=64)),
                ("method", fields.CharField(null=True, max_length=16)),
                ("path", fields.TextField(null=True, unique=False)),
                ("status", fields.IntField(null=True, db_index=True)),
                ("bytes_sent", fields.BigIntField(null=True)),
                ("request_time", fields.FloatField(null=True)),
                ("upstream_status", fields.CharField(null=True, max_length=64)),
                ("upstream_response_time", fields.CharField(null=True, max_length=64)),
                ("user_agent", fields.TextField(null=True, unique=False)),
                ("level", fields.CharField(null=True, max_length=16)),
                ("message", fields.TextField(null=True, unique=False)),
                ("source", fields.CharField(null=True, max_length=255)),
                ("raw_line", fields.TextField(unique=False)),
            ],
            options={
                "table": "nginx_logs",
                "app": "models",
                "unique_together": (("agent", "item_id"),),
                "indexes": [Index(fields=["agent_id", "occurred_at"]), Index(fields=["agent_id", "kind", "status"])],
                "pk_attr": "id",
                "table_description": "An NGINX access or error log entry.",
            },
            bases=["Model"],
        ),
        ops.CreateModel(
            name="OperationalLog",
            fields=[
                ("id", fields.IntField(generated=True, primary_key=True, unique=True, db_index=True)),
                ("created_at", CreatedAtField()),
                ("updated_at", UpdatedAtField()),
                ("deleted_at", SoftDeleteField(null=True)),
                (
                    "agent",
                    fields.ForeignKeyField(
                        "models.Agent",
                        source_field="agent_id",
                        db_constraint=True,
                        to_field="id",
                        related_name="operational_logs",
                        on_delete=OnDelete.CASCADE,
                    ),
                ),
                ("item_id", fields.CharField(max_length=64)),
                ("occurred_at", fields.DatetimeField(auto_now=False, auto_now_add=False)),
                ("received_at", fields.DatetimeField(auto_now=False, auto_now_add=False)),
                ("level", fields.CharField(db_index=True, max_length=16)),
                ("component", fields.CharField(null=True, max_length=128)),
                (
                    "category",
                    fields.CharField(
                        db_index=True,
                        description="startup, shutdown, policy, configuration, connectivity, runtime, other",
                        max_length=32,
                    ),
                ),
                ("message", fields.TextField(unique=False)),
                ("source", fields.CharField(null=True, max_length=255)),
                (
                    "attributes",
                    fields.JSONField(
                        default=dict, encoder=functools.partial(dumps, separators=(",", ":")), decoder=loads
                    ),
                ),
            ],
            options={
                "table": "operational_logs",
                "app": "models",
                "unique_together": (("agent", "item_id"),),
                "indexes": [Index(fields=["agent_id", "occurred_at"])],
                "pk_attr": "id",
                "table_description": "open-appsec's own operational log lines (start, stop, policy loads, failures), kept apart from security events.",
            },
            bases=["Model"],
        ),
        ops.CreateModel(
            name="SecurityEvent",
            fields=[
                ("id", fields.IntField(generated=True, primary_key=True, unique=True, db_index=True)),
                ("created_at", CreatedAtField()),
                ("updated_at", UpdatedAtField()),
                ("deleted_at", SoftDeleteField(null=True)),
                (
                    "agent",
                    fields.ForeignKeyField(
                        "models.Agent",
                        source_field="agent_id",
                        db_constraint=True,
                        to_field="id",
                        related_name="security_events",
                        on_delete=OnDelete.CASCADE,
                    ),
                ),
                ("item_id", fields.CharField(max_length=64)),
                (
                    "event_reference_id",
                    fields.CharField(
                        null=True,
                        db_index=True,
                        description="open-appsec's eventReferenceId, when it sends one: the id shown on its block page",
                        max_length=128,
                    ),
                ),
                ("occurred_at", fields.DatetimeField(auto_now=False, auto_now_add=False)),
                ("received_at", fields.DatetimeField(auto_now=False, auto_now_add=False)),
                ("event_name", fields.CharField(null=True, max_length=255)),
                ("severity", fields.CharField(null=True, max_length=32)),
                ("priority", fields.CharField(null=True, max_length=32)),
                ("confidence", fields.CharField(null=True, max_length=32)),
                (
                    "action",
                    fields.CharField(
                        null=True, db_index=True, description="securityAction (Prevent, Detect…)", max_length=32
                    ),
                ),
                (
                    "incident_type",
                    fields.CharField(
                        null=True,
                        db_index=True,
                        description="waapIncidentType (SQL Injection, Cross Site Scripting…)",
                        max_length=128,
                    ),
                ),
                ("incident_details", fields.TextField(null=True, unique=False)),
                ("source_ip", fields.CharField(null=True, db_index=True, max_length=64)),
                ("source_port", fields.IntField(null=True)),
                ("source_country", fields.CharField(null=True, max_length=64)),
                ("source_identifier", fields.CharField(null=True, max_length=255)),
                ("destination_ip", fields.CharField(null=True, max_length=64)),
                ("destination_port", fields.IntField(null=True)),
                ("host", fields.CharField(null=True, max_length=255)),
                ("http_method", fields.CharField(null=True, max_length=16)),
                ("uri_path", fields.TextField(null=True, unique=False)),
                ("uri_query", fields.TextField(null=True, unique=False)),
                ("asset_name", fields.CharField(null=True, max_length=255)),
                ("practice_type", fields.CharField(null=True, max_length=128)),
                ("practice_subtype", fields.CharField(null=True, max_length=128)),
                ("practice_name", fields.CharField(null=True, max_length=255)),
                ("rule_id", fields.CharField(null=True, max_length=128)),
                ("matched_location", fields.CharField(null=True, max_length=255)),
                ("matched_parameter", fields.CharField(null=True, max_length=255)),
                ("matched_sample", fields.TextField(null=True, unique=False)),
                ("match_reason", fields.TextField(null=True, unique=False)),
                ("found_indicators", fields.TextField(null=True, unique=False)),
                (
                    "source_format",
                    fields.CharField(description="syslog, cef or json: the format the line came in", max_length=16),
                ),
                (
                    "fields_raw",
                    fields.JSONField(
                        default=dict,
                        description="Every field the event carried, by its open-appsec name",
                        encoder=functools.partial(dumps, separators=(",", ":")),
                        decoder=loads,
                    ),
                ),
                ("raw_line", fields.TextField(unique=False)),
            ],
            options={
                "table": "security_events",
                "app": "models",
                "unique_together": (("agent", "item_id"),),
                "indexes": [Index(fields=["agent_id", "occurred_at"]), Index(fields=["occurred_at"])],
                "pk_attr": "id",
                "table_description": "One security incident reported by open-appsec, normalised for search, with every field it sent and the raw line.",
            },
            bases=["Model"],
        ),
    ]
