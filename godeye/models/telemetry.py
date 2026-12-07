"""Telemetry, one table per kind, all keyed to the agent that sent it.

Every item an agent queues carries a stable ``item_id`` (unique per agent), and every batch a ``batch_id``: a batch that is sent
again after a lost acknowledgement, or an item re-sent in a later batch after an agent restart, is never stored twice.
"""

from __future__ import annotations

from sillo.record import Model
from tortoise import fields


class IngestBatch(Model):
    """A batch an agent delivered: what makes delivery idempotent, and the delivery history Nobus can read."""

    agent = fields.ForeignKeyField("models.Agent", related_name="batches", on_delete=fields.CASCADE)
    batch_id = fields.CharField(max_length=64)
    received_at = fields.DatetimeField(db_index=True)
    #: How many items of each kind the batch held, and how many were new
    counts = fields.JSONField(default=dict)
    agent_version = fields.CharField(max_length=64, null=True)

    class Meta:
        table = "ingest_batches"
        unique_together = (("agent", "batch_id"),)


class MetricSeries(Model):
    """One Prometheus series (a metric name with one set of labels) on one agent, with what its counter last read."""

    agent = fields.ForeignKeyField("models.Agent", related_name="series", on_delete=fields.CASCADE)
    name = fields.CharField(max_length=255, db_index=True)
    labels = fields.JSONField(default=dict)
    #: SHA-1 of the sorted labels, so a series is found without comparing JSON
    labels_key = fields.CharField(max_length=40)
    #: counter, gauge, histogram, summary, untyped (as the exposition declared it)
    metric_type = fields.CharField(max_length=16, default="untyped")
    help = fields.TextField(default="")
    last_value = fields.FloatField(null=True)
    last_sampled_at = fields.DatetimeField(null=True)
    #: Times the counter went down (the WAF restarted)
    resets = fields.IntField(default=0)

    class Meta:
        table = "metric_series"
        unique_together = (("agent", "name", "labels_key"),)


class MetricSample(Model):
    """A sample as scraped, with the increase since the previous one for counters."""

    series = fields.ForeignKeyField("models.MetricSeries", related_name="samples", on_delete=fields.CASCADE)
    agent = fields.ForeignKeyField("models.Agent", related_name="samples", on_delete=fields.CASCADE)
    name = fields.CharField(max_length=255)
    value = fields.FloatField()
    #: Increase since the previous sample (counters only), after a reset, the new value itself
    delta = fields.FloatField(null=True)
    reset = fields.BooleanField(default=False)
    sampled_at = fields.DatetimeField()

    class Meta:
        table = "metric_samples"
        unique_together = (("series", "sampled_at"),)
        indexes = (("agent_id", "name", "sampled_at"),)


class MetricRollup(Model):
    """An hour of one metric on one agent, all its series together: what analytics read instead of raw samples."""

    agent = fields.ForeignKeyField("models.Agent", related_name="rollups", on_delete=fields.CASCADE)
    name = fields.CharField(max_length=255)
    bucket = fields.DatetimeField()
    #: Sum of counter increases in the hour
    delta_sum = fields.FloatField(default=0)
    value_min = fields.FloatField(null=True)
    value_max = fields.FloatField(null=True)
    value_last = fields.FloatField(null=True)
    value_sum = fields.FloatField(default=0)
    samples = fields.IntField(default=0)

    class Meta:
        table = "metric_rollups"
        unique_together = (("agent", "name", "bucket"),)
        indexes = (("name", "bucket"),)


class SecurityEvent(Model):
    """One security incident reported by open-appsec, normalised for search, with every field it sent and the raw line."""

    agent = fields.ForeignKeyField("models.Agent", related_name="security_events", on_delete=fields.CASCADE)
    item_id = fields.CharField(max_length=64)
    #: open-appsec's eventReferenceId, when it sends one: the id shown on its block page
    event_reference_id = fields.CharField(max_length=128, null=True, db_index=True)
    occurred_at = fields.DatetimeField()
    received_at = fields.DatetimeField()
    event_name = fields.CharField(max_length=255, null=True)
    severity = fields.CharField(max_length=32, null=True)
    priority = fields.CharField(max_length=32, null=True)
    confidence = fields.CharField(max_length=32, null=True)
    #: securityAction (Prevent, Detect…)
    action = fields.CharField(max_length=32, null=True, db_index=True)
    #: waapIncidentType (SQL Injection, Cross Site Scripting…)
    incident_type = fields.CharField(max_length=128, null=True, db_index=True)
    incident_details = fields.TextField(null=True)
    source_ip = fields.CharField(max_length=64, null=True, db_index=True)
    source_port = fields.IntField(null=True)
    source_country = fields.CharField(max_length=64, null=True)
    source_identifier = fields.CharField(max_length=255, null=True)
    destination_ip = fields.CharField(max_length=64, null=True)
    destination_port = fields.IntField(null=True)
    host = fields.CharField(max_length=255, null=True)
    http_method = fields.CharField(max_length=16, null=True)
    uri_path = fields.TextField(null=True)
    uri_query = fields.TextField(null=True)
    asset_name = fields.CharField(max_length=255, null=True)
    practice_type = fields.CharField(max_length=128, null=True)
    practice_subtype = fields.CharField(max_length=128, null=True)
    practice_name = fields.CharField(max_length=255, null=True)
    rule_id = fields.CharField(max_length=128, null=True)
    matched_location = fields.CharField(max_length=255, null=True)
    matched_parameter = fields.CharField(max_length=255, null=True)
    matched_sample = fields.TextField(null=True)
    match_reason = fields.TextField(null=True)
    found_indicators = fields.TextField(null=True)
    #: syslog, cef or json: the format the line came in
    source_format = fields.CharField(max_length=16)
    #: Every field the event carried, by its open-appsec name
    fields_raw = fields.JSONField(default=dict)
    raw_line = fields.TextField()

    class Meta:
        table = "security_events"
        unique_together = (("agent", "item_id"),)
        indexes = (("agent_id", "occurred_at"), ("occurred_at",))


class OperationalLog(Model):
    """open-appsec's own operational log lines (start, stop, policy loads, failures), kept apart from security events."""

    agent = fields.ForeignKeyField("models.Agent", related_name="operational_logs", on_delete=fields.CASCADE)
    item_id = fields.CharField(max_length=64)
    occurred_at = fields.DatetimeField()
    received_at = fields.DatetimeField()
    level = fields.CharField(max_length=16, db_index=True)
    component = fields.CharField(max_length=128, null=True)
    #: startup, shutdown, policy, configuration, connectivity, runtime, other
    category = fields.CharField(max_length=32, db_index=True)
    message = fields.TextField()
    source = fields.CharField(max_length=255, null=True)
    attributes = fields.JSONField(default=dict)

    class Meta:
        table = "operational_logs"
        unique_together = (("agent", "item_id"),)
        indexes = (("agent_id", "occurred_at"),)


class NginxLog(Model):
    """An NGINX access or error log entry."""

    agent = fields.ForeignKeyField("models.Agent", related_name="nginx_logs", on_delete=fields.CASCADE)
    item_id = fields.CharField(max_length=64)
    #: access or error
    kind = fields.CharField(max_length=8, db_index=True)
    occurred_at = fields.DatetimeField()
    received_at = fields.DatetimeField()
    vhost = fields.CharField(max_length=255, null=True)
    remote_addr = fields.CharField(max_length=64, null=True)
    method = fields.CharField(max_length=16, null=True)
    path = fields.TextField(null=True)
    status = fields.IntField(null=True, db_index=True)
    bytes_sent = fields.BigIntField(null=True)
    request_time = fields.FloatField(null=True)
    upstream_status = fields.CharField(max_length=64, null=True)
    upstream_response_time = fields.CharField(max_length=64, null=True)
    user_agent = fields.TextField(null=True)
    level = fields.CharField(max_length=16, null=True)
    message = fields.TextField(null=True)
    source = fields.CharField(max_length=255, null=True)
    raw_line = fields.TextField()

    class Meta:
        table = "nginx_logs"
        unique_together = (("agent", "item_id"),)
        indexes = (("agent_id", "occurred_at"), ("agent_id", "kind", "status"))


class HealthSnapshot(Model):
    """The server and the agent at one moment: resources, processes, queue and connectivity."""

    agent = fields.ForeignKeyField("models.Agent", related_name="health_snapshots", on_delete=fields.CASCADE)
    item_id = fields.CharField(max_length=64)
    sampled_at = fields.DatetimeField()
    cpu_percent = fields.FloatField(null=True)
    load_average = fields.JSONField(default=list)
    memory_total_bytes = fields.BigIntField(null=True)
    memory_used_bytes = fields.BigIntField(null=True)
    memory_percent = fields.FloatField(null=True)
    #: Per mount point: total, used and free bytes, and the used share
    disks = fields.JSONField(default=list)
    disk_free_min_bytes = fields.BigIntField(null=True)
    disk_used_max_percent = fields.FloatField(null=True)
    uptime_seconds = fields.FloatField(null=True)
    #: agent, open-appsec and nginx: running or not
    processes = fields.JSONField(default=dict)
    #: The agent's local queue: size, bytes, oldest item, dropped counts
    queue = fields.JSONField(default=dict)
    #: Each collector's last success and last failure
    collectors = fields.JSONField(default=dict)
    connectivity = fields.JSONField(default=dict)

    class Meta:
        table = "health_snapshots"
        unique_together = (("agent", "item_id"),)
        indexes = (("agent_id", "sampled_at"),)


class CollectionFailure(Model):
    """A collector on the agent that could not collect (a scrape that failed, a log that can't be read)."""

    agent = fields.ForeignKeyField("models.Agent", related_name="collection_failures", on_delete=fields.CASCADE)
    item_id = fields.CharField(max_length=64)
    collector = fields.CharField(max_length=64, db_index=True)
    occurred_at = fields.DatetimeField()
    message = fields.TextField()
    #: Failures folded into this one since the agent last reported (it reports a run of failures once)
    count = fields.IntField(default=1)

    class Meta:
        table = "collection_failures"
        unique_together = (("agent", "item_id"),)
        indexes = (("agent_id", "occurred_at"),)
