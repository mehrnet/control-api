import contextlib
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from native_streams import sqlite_worker


class NativeStreamTests(unittest.TestCase):
    def test_transport_update_preserves_clients_and_membership_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'x-ui.db'
            stream=json.dumps({'network':'xhttp','security':'none','xhttpSettings':{'path':'/p/test/','mode':'packet-up','xPaddingBytes':'50-250'}})
            clients=json.dumps({'clients':[{'email':'existing-user','id':'existing-identity'}]})
            with sqlite3.connect(path) as db:
                db.execute('CREATE TABLE inbounds(id INTEGER PRIMARY KEY,port INTEGER,stream_settings TEXT,settings TEXT)')
                db.execute('CREATE TABLE client_inbounds(client_id INTEGER,inbound_id INTEGER)')
                db.execute('INSERT INTO inbounds VALUES(?,?,?,?)',(1,48008,stream,clients))
                db.execute('INSERT INTO client_inbounds VALUES(123,1)')
            with contextlib.redirect_stdout(io.StringIO()) as out:sqlite_worker(path)
            self.assertEqual(json.loads(out.getvalue())['native_worker_streams_updated'],1)
            with sqlite3.connect(path) as db:
                row=db.execute('SELECT port,stream_settings,settings FROM inbounds WHERE id=1').fetchone()
                self.assertEqual(row[0],48008);self.assertEqual(row[2],clients)
                self.assertEqual(db.execute('SELECT * FROM client_inbounds').fetchall(),[(123,1)])
                updated=json.loads(row[1]);self.assertEqual(updated['sockopt']['tcpUserTimeout'],180000)
                self.assertEqual(updated['xhttpSettings']['xmux']['hKeepAlivePeriod'],25)
                self.assertEqual(updated['xhttpSettings']['path'],'/p/test/')
            with contextlib.redirect_stdout(io.StringIO()) as out:sqlite_worker(path)
            self.assertEqual(json.loads(out.getvalue())['native_worker_streams_updated'],0)


if __name__=='__main__':unittest.main()
