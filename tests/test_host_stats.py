import os

from o3_controller.host_stats import ControllerHostSampler


def test_controller_host_sampler_reports_percentages_and_uptime(tmp_path, monkeypatch):
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "stat").write_text("cpu  100 0 50 850 0 0 0 0 0 0\n")
    (proc / "meminfo").write_text(
        "MemTotal:       1000 kB\nMemAvailable:    600 kB\n"
    )
    (proc / "uptime").write_text("93784.50 0.00\n")
    sampler = ControllerHostSampler(tmp_path, proc_root=proc)
    (proc / "stat").write_text("cpu  130 0 60 900 10 0 0 0 0 0\n")
    monkeypatch.setattr(
        os, "statvfs",
        lambda _path: type("VFS", (), {
            "f_blocks": 1000, "f_bavail": 250, "f_frsize": 4096,
        })(),
    )

    value = sampler.sample()

    assert value["cpu_percent"] == 40.0
    assert value["memory_percent"] == 40.0
    assert value["memory_used_bytes"] == 400 * 1024
    assert value["disk_percent"] == 75.0
    assert value["uptime_seconds"] == 93784.5


def test_controller_host_sampler_survives_missing_proc_files(tmp_path):
    value = ControllerHostSampler(tmp_path, proc_root=tmp_path / "missing").sample()

    assert value["cpu_percent"] is None
    assert value["memory_percent"] is None
    assert value["uptime_seconds"] is None
