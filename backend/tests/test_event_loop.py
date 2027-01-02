import os,sys,tempfile
from pathlib import Path
from fastapi.testclient import TestClient
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
os.environ['APP_DB']=str(Path(tempfile.mkdtemp(prefix='regression-'))/'test.db')
os.environ['OWNER_SETUP_TOKEN']='test-only-setup-token-1234567890123'
# Import a private copy of the app, then put back whatever other test modules loaded.
_previous=sys.modules.pop('main',None)
import main
if _previous is not None:
    sys.modules['main']=_previous
OWNER={'username':'qaowner','password':'DemoPassword123!'}
client=TestClient(main.app)
assert client.post('/api/auth/register',json={**OWNER,'setup_token':os.environ['OWNER_SETUP_TOKEN']}).status_code==201
assert client.post('/api/auth/login',json=OWNER).status_code==200

import asyncio

def test_dns_lookup_for_a_check_does_not_block_the_event_loop(monkeypatch):
    seen=[]
    def fake_validate(url,*,require_allowlist=False):
        try:
            asyncio.get_running_loop();seen.append('on event loop')
        except RuntimeError:
            seen.append('worker thread')
        return 'example.com','93.184.216.34'
    async def fake_status(*args):
        return 200
    monkeypatch.setattr(main,'valid_public_url',fake_validate)
    monkeypatch.setattr(main,'status_from_pinned_address',fake_status)
    created=client.post('/api/items',json={'name':'Example','url':'https://example.com'}).json()
    seen.clear()
    assert client.post(f"/api/check/{created['id']}").json()['ok']
    assert seen==['worker thread']
