from ops.scripts.optimize_o3_cores import optimize


def test_optimizer_never_clamps_operator_idle_policy_back_to_three_minutes():
    core = {'inbounds': [], 'outbounds': [],
            'policy': {'levels': {'0': {'connIdle': 1800}}}}
    result, changes = optimize(core)
    assert result['policy']['levels']['0']['connIdle'] == 1800
    assert 'policy/levels/0/connIdle' not in changes


def test_optimizer_new_core_defaults_to_thirty_minutes():
    result, _ = optimize({'inbounds': [], 'outbounds': []})
    assert result['policy']['levels']['0']['connIdle'] == 1800
