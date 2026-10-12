import pytest

from o3_controller.store import Store
from o3_controller.topology import cluster_for_port, customer_port


@pytest.mark.parametrize(
    ("cluster", "expected"),
    [("A", 10000), ("B", 20000), ("C", 30000), ("D", 40000), ("E", 50000)],
)
def test_customer_port_clusters(cluster: str, expected: int):
    assert customer_port(cluster, 0, 0, 0) == expected
    assert customer_port(cluster, 9, 9, 99) == expected + 9999
    assert cluster_for_port(expected) == cluster


def test_existing_cluster_c_port_is_unchanged():
    assert customer_port("C", 1, 5, 83) == 31583


def test_customer_port_rejects_out_of_range_parts():
    with pytest.raises(ValueError):
        customer_port("F", 0, 0, 0)
    with pytest.raises(ValueError):
        customer_port("C", 10, 0, 0)


def test_cluster_priorities_control_new_panel_placement(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    cells = store.set_cluster_priorities(
        "cell-1", {"B": 1, "C": 2, "A": 3, "D": 4, "E": 5},
    )
    assert [row["cluster_id"] for row in cells[0]["clusters"]] == ["B", "C", "A", "D", "E"]
    panel = store.upsert_panel({
        "id": "first", "name": "First", "base_url": "https://first.example",
    })
    assert panel["o3_cluster_id"] == "B"
    assert panel["o3_slot"] == 0
