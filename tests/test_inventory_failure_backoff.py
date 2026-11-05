from o3_controller.store import Store


def test_inventory_failure_backoff_is_capped_and_portable(tmp_path, monkeypatch):
    monkeypatch.setattr("o3_controller.store.time.time", lambda: 1800000000)
    store = Store(tmp_path / 'control.sqlite')
    previous = 0
    for _ in range(12):
        row = store.fail_panel_inventory('example', 'upstream failed')
        assert row['state'] == 'failed'
        assert row['consecutive_failures'] > previous
        previous = row['consecutive_failures']
        assert row['next_due_at_ms'] == 1800000000000 + min(15 * 2 ** (previous - 1), 960) * 1000
