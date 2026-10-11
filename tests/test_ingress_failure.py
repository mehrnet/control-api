from o3_controller.routing import _relay_is_reachable


def test_confirmed_failure_does_not_expire():
    assert not _relay_is_reachable({}, {
        'checked_at_ms': 1, 'ssh_ok': False, 'consecutive_failures': 3,
    })


def test_success_allows_recovery():
    assert _relay_is_reachable({}, {
        'checked_at_ms': 1, 'ssh_ok': True, 'consecutive_failures': 0,
    })
