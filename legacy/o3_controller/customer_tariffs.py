"""Dated, immutable billing boundaries; amounts are integer microdollars."""
from datetime import datetime, timezone
from decimal import Decimal

TB = 10**12


def units(rate):
    value = Decimal(str(rate)) * 1_000_000
    if not value.is_finite() or value <= 0 or value != value.to_integral_value():
        raise ValueError('invalid tariff')
    return int(value)


def initialize(db):
    db.execute('''CREATE TABLE IF NOT EXISTS customer_tariff_boundaries (
        panel_id TEXT NOT NULL, change_id TEXT NOT NULL, effective_at_ms BIGINT NOT NULL,
        base_bytes BIGINT NOT NULL, base_units BIGINT NOT NULL,
        rate_units BIGINT NOT NULL, PRIMARY KEY(panel_id,change_id))''')


def target(db, panel_id, observed, policy, now=None, post_bytes=None):
    old_rate = units(policy['rate_per_tb'])
    change = policy.get('scheduled_change')
    if not change:
        return observed * old_rate // TB, str(policy['rate_per_tb'])
    effective = datetime.fromisoformat(change['effective_at'])
    if effective.tzinfo is None:
        raise ValueError('tariff date must have timezone')
    cutoff = int(effective.timestamp() * 1000)
    if cutoff % 300_000:
        raise ValueError('tariff boundary must align to a five-minute metering bucket')
    current = now or datetime.now(timezone.utc)
    if current < effective:
        return observed * old_rate // TB, str(policy['rate_per_tb'])
    new_rate = units(change['rate_per_tb'])
    boundary = db.execute('SELECT * FROM customer_tariff_boundaries WHERE panel_id=? AND change_id=?',
                          (panel_id, change['id'])).fetchone()
    if boundary is None:
        # Canonical ingress rollups retain collection-time buckets. Subtract
        # post-boundary bytes before freezing the lifetime old-rate baseline.
        if post_bytes is None:
            row = db.execute('''SELECT COALESCE(SUM(rx_bytes+tx_bytes),0) AS bytes
                FROM traffic_meter_5m WHERE panel_id=? AND edge_accounted=1 AND bucket_ms>=?''',
                (panel_id, cutoff)).fetchone()
            post_bytes = row['bytes']
        post = int(post_bytes)
        if post > observed:
            raise RuntimeError('post-boundary usage exceeds canonical total')
        base = observed - post
        db.execute('''INSERT INTO customer_tariff_boundaries
            (panel_id,change_id,effective_at_ms,base_bytes,base_units,rate_units)
            VALUES (?,?,?,?,?,?)''',
            (panel_id,change['id'],cutoff,base,base*old_rate//TB,new_rate))
        boundary = db.execute('SELECT * FROM customer_tariff_boundaries WHERE panel_id=? AND change_id=?',
                              (panel_id,change['id'])).fetchone()
    if int(boundary['effective_at_ms']) != cutoff or int(boundary['rate_units']) != new_rate:
        raise RuntimeError('an applied tariff boundary is immutable')
    delta = observed - int(boundary['base_bytes'])
    if delta < 0:
        raise RuntimeError('usage decreased below tariff boundary')
    return int(boundary['base_units']) + delta * new_rate // TB, str(change['rate_per_tb'])
