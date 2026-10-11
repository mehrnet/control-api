from o3_controller.telemetry import TelemetryCollector


class FailingCollector(TelemetryCollector):
    def __init__(self):
        super().__init__(store=None, interval_seconds=1)
        self.calls = 0

    def collect_once(self, now_ms=None):
        self.calls += 1
        if self.calls == 1:
            raise RuntimeError("database is locked")
        self._stop.set()
        return []


def test_collector_loop_survives_a_failed_sample():
    collector = FailingCollector()
    collector._run()
    assert collector.calls == 2
