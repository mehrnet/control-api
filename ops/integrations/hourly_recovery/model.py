"""Conservative hourly payload floors; never manufacture wire overhead or time bins."""
import hashlib
import json

HOUR = 3_600_000


def shortfall(source, recorded):
    """Bound corrections by whole-window evidence as well as each hour.

    Hour boundary sampling skew must not turn a wire surplus in one hour into
    additional charges in a neighboring hour. Never subtract billed usage.
    """
    budget = max(0, sum(source.values()) - sum(recorded.values()))
    result = {}
    for hour in sorted(source):
        amount = min(budget, max(0, source[hour] - recorded.get(hour, 0)))
        result[hour] = amount
        budget -= amount
    return result


def allocate(total, upload, download):
    if min(total, upload, download) < 0 or total > upload + download:
        raise ValueError('invalid correction counters')
    rx = total * upload // (upload + download) if upload + download else 0
    return rx, total - rx


def identity(panel, zone, hour):
    key = f'panel-hour-v1:{panel}:{zone}:{hour}'
    return 'recovery-' + hashlib.sha256(key.encode()).hexdigest()[:24]


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
