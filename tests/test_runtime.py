import threading
import time

from o3_controller.runtime import CrossProcessLock, WorkerLeadership


def test_standby_retries_and_promotes_after_kernel_lock_release(tmp_path):
    leader = WorkerLeadership(tmp_path, slot="worker-blue", build_id="a")
    standby = WorkerLeadership(tmp_path, slot="worker-green", build_id="b")
    stop = threading.Event()

    assert leader.acquire() is True
    promoted = []
    contender = threading.Thread(
        target=lambda: promoted.append(standby.wait_for_acquire(
            stop, minimum_delay=0.01, maximum_delay=0.02,
        ))
    )
    contender.start()
    time.sleep(0.03)
    assert standby.owned is False

    leader.release()
    contender.join(1)

    assert promoted == [True]
    assert standby.owned is True
    standby.release()


def test_standby_stops_contending_on_shutdown(tmp_path):
    leader = WorkerLeadership(tmp_path, slot="worker-blue", build_id="a")
    standby = WorkerLeadership(tmp_path, slot="worker-green", build_id="b")
    stop = threading.Event()
    assert leader.acquire() is True

    result = []
    contender = threading.Thread(
        target=lambda: result.append(standby.wait_for_acquire(
            stop, minimum_delay=0.01, maximum_delay=0.02,
        ))
    )
    contender.start()
    time.sleep(0.03)
    stop.set()
    contender.join(1)

    assert result == [False]
    assert standby.owned is False
    leader.release()


def test_startup_grace_gives_existing_contender_priority(tmp_path):
    leader = WorkerLeadership(tmp_path, slot="worker-blue", build_id="a")
    stop = threading.Event()
    stop.set()

    started = time.monotonic()
    assert leader.wait_for_acquire(stop, initial_delay=1) is False
    assert time.monotonic() - started < 0.1
    assert leader.owned is False


class FakeCursor:
    def __init__(self, value=True):
        self.value = value

    def fetchone(self):
        return (self.value,)


class FakePostgres:
    def __init__(self, acquired=True):
        self.acquired = acquired
        self.closed = False
        self.statements = []

    def execute(self, sql, parameters=None):
        self.statements.append((sql, parameters))
        if "pg_try_advisory_lock" in sql:
            return FakeCursor(self.acquired)
        return FakeCursor(True)

    def close(self):
        self.closed = True


def test_postgres_advisory_lock_supports_cross_host_leadership(tmp_path):
    connection = FakePostgres()
    calls = []
    leader = WorkerLeadership(
        tmp_path, slot="worker-blue", build_id="a",
        postgres_dsn="postgresql://db/o3",
        postgres_connect=lambda *args, **kwargs: calls.append((args, kwargs)) or connection,
    )

    assert leader.acquire() is True
    assert leader.owned is True
    assert leader.refresh() is True
    leader.release()

    assert calls[0][1] == {"autocommit": True, "connect_timeout": 5}
    assert any("pg_try_advisory_lock" in sql for sql, _ in connection.statements)
    assert any("pg_advisory_unlock" in sql for sql, _ in connection.statements)
    assert connection.closed is True


def test_postgres_contender_stays_standby_when_lock_is_owned(tmp_path):
    connection = FakePostgres(acquired=False)
    contender = WorkerLeadership(
        tmp_path, slot="worker-green", build_id="b",
        postgres_dsn="postgresql://db/o3",
        postgres_connect=lambda *args, **kwargs: connection,
    )

    assert contender.acquire() is False
    assert contender.owned is False
    assert connection.closed is True


def test_cross_process_lock_excludes_and_recovers_with_flock(tmp_path):
    first = CrossProcessLock(tmp_path, name="inventory-scan")
    second = CrossProcessLock(tmp_path, name="inventory-scan")

    assert first.acquire() is True
    assert second.acquire(timeout=0.02, poll_interval=0.005) is False
    first.release()
    assert second.acquire() is True
    second.release()


def test_cross_process_lock_uses_named_postgres_advisory_lock(tmp_path):
    connection = FakePostgres()
    lock = CrossProcessLock(
        tmp_path, name="inventory-scan", postgres_dsn="postgresql://db/o3",
        postgres_connect=lambda *args, **kwargs: connection,
    )

    assert lock.acquire() is True
    lock.release()

    parameters = [
        parameters for sql, parameters in connection.statements
        if "pg_try_advisory_lock" in sql
    ]
    assert parameters == [("o3-controller-inventory-scan",)]
    assert connection.closed is True
