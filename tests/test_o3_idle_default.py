from ops.scripts.optimize_o3_cores import optimize


def test_optimizer_never_clamps_operator_idle_policy_back_to_three_minutes():
    core = {'inbounds': [], 'outbounds': [],
            'policy': {'levels': {'0': {'connIdle': 3600}}}}
    result, changes = optimize(core)
    assert result['policy']['levels']['0']['connIdle'] == 3600
    assert 'policy/levels/0/connIdle' not in changes


def test_optimizer_new_core_defaults_to_one_hour():
    result, _ = optimize({'inbounds': [], 'outbounds': []})
    assert result['policy']['levels']['0']['connIdle'] == 3600


def test_optimizer_keeps_transport_resilience_defaults():
    result, _ = optimize({'inbounds': [{'tag':'service','port':1234,'protocol':'vless'}], 'outbounds': []})
    level=result['policy']['levels']['0']
    assert level['handshake']==30
    assert result['inbounds'][0]['streamSettings']['sockopt']['tcpKeepAliveIdle']==90
    assert result['inbounds'][0]['streamSettings']['sockopt']['tcpUserTimeout']==180000
