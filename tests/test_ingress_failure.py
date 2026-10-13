from o3_controller.routing import _relay_is_reachable


def test_confirmed_failure_does_not_expire():
    assert not _relay_is_reachable({}, {
        'checked_at_ms': 1, 'ssh_ok': False, 'consecutive_failures': 3,
    })


def test_success_allows_recovery():
    assert _relay_is_reachable({}, {
        'checked_at_ms': 1, 'ssh_ok': True, 'consecutive_failures': 0,
    })


def test_agent_and_authoritative_icmp_override_ssh_auth_failure():
    assert _relay_is_reachable({}, {
        'checked_at_ms': 1,
        'ssh_ok': False,
        'agent_ok': True,
        'icmp_authoritative': True,
        'icmp_ok': True,
        'consecutive_failures': 30,
    })


def test_agent_does_not_override_authoritative_icmp_blackhole():
    assert not _relay_is_reachable({}, {
        'checked_at_ms': 1,
        'ssh_ok': False,
        'agent_ok': True,
        'icmp_authoritative': True,
        'icmp_ok': False,
        'consecutive_failures': 30,
        'icmp_consecutive_failures': 30,
    })
