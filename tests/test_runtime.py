import threading
import time

from o3_controller.runtime import WorkerLeadership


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
