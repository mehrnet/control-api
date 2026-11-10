import copy,json
PROFILE='o3-xhttp-explicit-20261110'
def stream_updated(stream):
 value=copy.deepcopy(stream)
 if value.get('network') not in ['xhttp','splithttp']:return value
 x=value.get('xhttpSettings') or value.get('splithttpSettings')
 if not x or not x.get('path','').startswith('/p/ztxjb0/'):return value
 x.update({'scMaxEachPostBytes':1000000,'scMaxConcurrentPosts':100,'scMinPostsIntervalMs':30,'xPaddingBytes':'50-250','noGRPCHeader':False,'xmux':{'hKeepAlivePeriod':25}})
 return value
"""Column-only native 3x-ui transport updates; never replace client settings."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

if "stream_updated" not in globals():
    from policy import stream_updated, PROFILE


def transformed(row):
    stream = json.loads(row['stream_settings'] or '{}')
    return json.dumps(stream_updated(stream), separators=(',', ':'))


def postgres(node_ids):
    if not node_ids or any(not isinstance(n,int) or n<=0 for n in node_ids):
        raise ValueError('stable O3 node IDs required')
    ids=','.join(str(n) for n in node_ids)
    scope=f"node_id IN ({ids}) OR (coalesce(node_id,0)=0 AND port IN (48008,48108,48208,48308,48408))"
    def sql(query):
        result=subprocess.run(['docker','exec','-i','kovira-xui-postgres-1','sh','-c',
            'exec psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At'],
            input=query,text=True,capture_output=True,timeout=30)
        if result.returncode:raise RuntimeError('native transport transaction failed: '+result.stderr[-300:])
        return result.stdout.strip()
    rows=json.loads(sql("SELECT coalesce(json_agg(row_to_json(x)),'[]'::json) FROM "
        f"(SELECT id,node_id,port,stream_settings FROM inbounds WHERE {scope} ORDER BY id) x;"))
    if not rows:raise ValueError('no scoped native inbounds')
    root=Path('/root')/PROFILE;root.mkdir(mode=0o700,exist_ok=True)
    backup=root/'native-inbound-streams-before.json'
    if not backup.exists():backup.write_text(json.dumps(rows));backup.chmod(0o600)
    statements=[]
    quote=lambda v:"'"+v.replace("'","''")+"'"
    for row in rows:
        new=transformed(row)
        if json.loads(new)==json.loads(row['stream_settings'] or '{}'):continue
        statements.append(f"UPDATE inbounds SET stream_settings={quote(new)} WHERE id={int(row['id'])} "
            f"AND stream_settings={quote(row['stream_settings'])}; "
            "IF NOT FOUND THEN RAISE EXCEPTION 'native stream changed concurrently'; END IF;")
    if statements:sql("DO $repair$ BEGIN "+' '.join(statements)+" END $repair$;")
    print(json.dumps({'native_master_streams_updated':len(statements),'scoped_inbounds':len(rows)}))


def postgres_worker():
    import shlex
    info=json.loads(subprocess.check_output(['docker','inspect','o3-p8-kovira-xui'],text=True))[0]
    env=dict(e.split('=',1) for e in info['Config']['Env'] if '=' in e)
    if env.get('XUI_DB_TYPE')!='postgres':raise ValueError('unexpected native database backend')
    dsn=dict(e.split('=',1) for e in shlex.split(env['XUI_DB_DSN']))
    def sql(query):
        result=subprocess.run(['docker','exec','-i','o3-xui-postgres','psql','-v','ON_ERROR_STOP=1',
            '-U',dsn['user'],'-d',dsn['dbname'],'-At'],input=query,text=True,capture_output=True,timeout=30)
        if result.returncode:raise RuntimeError('native worker transport transaction failed')
        return result.stdout.strip()
    rows=json.loads(sql("SELECT coalesce(json_agg(row_to_json(x)),'[]'::json) FROM (SELECT id,port,stream_settings FROM inbounds ORDER BY id) x;"))
    if not rows:raise ValueError('native worker has no inbounds')
    root=Path('/var/lib/o3/o3-p8-kovira-xui')/PROFILE;root.mkdir(mode=0o700,exist_ok=True)
    backup=root/'native-streams-before.json'
    if not backup.exists():backup.write_text(json.dumps(rows));backup.chmod(0o600)
    quote=lambda v:"'"+v.replace("'","''")+"'"
    statements=[]
    for row in rows:
        new=transformed(row)
        if json.loads(new)==json.loads(row['stream_settings'] or '{}'):continue
        statements.append(f"UPDATE inbounds SET stream_settings={quote(new)} WHERE id={int(row['id'])} "
            f"AND stream_settings={quote(row['stream_settings'])}; "
            "IF NOT FOUND THEN RAISE EXCEPTION 'native stream changed concurrently'; END IF;")
    if statements:sql("DO $repair$ BEGIN "+' '.join(statements)+" END $repair$;")
    print(json.dumps({'native_worker_streams_updated':len(statements),'scoped_inbounds':len(rows)}))


def sqlite_worker(path=None):
    path=Path(path or '/var/lib/o3/o3-p8-kovira-xui/data/x-ui.db')
    db=sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,timeout=20)
    db.row_factory=sqlite3.Row
    try:
        db.execute('BEGIN IMMEDIATE')
        rows=[dict(r) for r in db.execute('SELECT id,port,stream_settings FROM inbounds')]
        if not rows:raise ValueError('native worker has no inbounds')
        backup=path.parent/('stream-settings-before-'+PROFILE+'.json')
        if not backup.exists():backup.write_text(json.dumps(rows));backup.chmod(0o600)
        changed=0
        for row in rows:
            new=transformed(row)
            if json.loads(new)==json.loads(row['stream_settings'] or '{}'):continue
            result=db.execute('UPDATE inbounds SET stream_settings=? WHERE id=? AND stream_settings=?',
                              (new,row['id'],row['stream_settings']))
            if result.rowcount!=1:raise ValueError('native stream changed concurrently')
            changed+=1
        db.commit()
    except BaseException:
        db.rollback();raise
    finally:db.close()
    print(json.dumps({'native_worker_streams_updated':changed,'scoped_inbounds':len(rows)}))


if __name__=='__main__':
    if sys.argv[1]=='postgres':postgres(json.loads(sys.argv[2]))
    elif sys.argv[1]=='sqlite':sqlite_worker()
    elif sys.argv[1]=='worker':postgres_worker()
    else:raise ValueError('invalid native transport target')
