import json
import pytest
from o3_controller.client import PanelError
from o3_controller.pasarguard_inventory import core_projection, MAX_CORE_BYTES, _cache
from test_core_scope import PasarGuardClient
from o3_controller.config import PanelConfig


def test_stock_core_fallback_is_bounded_projected_and_cached_for_fingerprints():
    _cache.clear()
    class Stock(PasarGuardClient):
        native_calls=0
        def get(self,path):
            if '/o3/inventory' in path: raise PanelError('HTTP Error 404: Not Found')
            return super().get(path)
        def _request(self,path,**kwargs):
            assert path=='/api/core/62' and kwargs['max_bytes']==MAX_CORE_BYTES
            self.native_calls+=1
            return {'id':62,'name':'Mehr','config':{'inbounds':[{'tag':'de1','port':1234,'protocol':'vless',
                    'settings':{'clients':[{'id':'never-retain-this'}]},'streamSettings':{'realitySettings':{'privateKey':'secret'}}}]}}
    client=Stock(PanelConfig(id='stock',name='Stock',base_url='https://stock.test',api_token='test',managed_core_ids=('62',)))
    result=client.scan()
    assert not result['errors']
    assert result['cores'][0]['config']['inbounds'][0]['port']==1234
    assert 'never-retain-this' not in json.dumps(result) and 'privateKey' not in json.dumps(result)
    assert core_projection(client,['62'],fingerprint=True)==result['cores']
    assert client.native_calls==1


def test_native_response_size_limit_rejects_before_parsing():
    from unittest.mock import Mock, MagicMock
    from o3_controller.client import PanelClient
    client=PanelClient(PanelConfig(id='bounded',name='Bounded',base_url='https://stock.test',api_token='test'))
    response=Mock();response.read.return_value=b' '*9
    manager=MagicMock();manager.__enter__.return_value=response
    client._opener=Mock();client._opener.open.return_value=manager
    with pytest.raises(PanelError,match='safe size limit'):
        client._request('/api/core/62',max_bytes=8)
    response.read.assert_called_once_with(9)
