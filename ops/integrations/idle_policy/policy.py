"""Change idle limits while preserving every unrelated Xray setting."""
from copy import deepcopy

SECONDS = 1800


def updated(core):
    value = deepcopy(core)
    levels = value.setdefault('policy', {}).setdefault('levels', {})
    if not isinstance(levels, dict):
        raise ValueError('invalid policy levels')
    levels.setdefault('0', {})
    for level in levels.values():
        if not isinstance(level, dict):
            raise ValueError('invalid policy level')
        level['connIdle'] = SECONDS
    return value


def values(core):
    return {key: level.get('connIdle') for key, level in core.get('policy', {}).get('levels', {}).items()}
