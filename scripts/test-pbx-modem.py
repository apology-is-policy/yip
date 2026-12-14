"""Pair real Modem commands in an isolated offline PBX."""
from concurrent.futures import ThreadPoolExecutor
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

ap=argparse.ArgumentParser()
ap.add_argument('binary',type=Path)
binary=str(ap.parse_args().binary.resolve())
with tempfile.TemporaryDirectory(dir='/tmp',prefix='ym-') as temp:
    base=Path(temp)
    (base/'tmp').mkdir()
    env=dict(os.environ, HOME=temp, TMPDIR=str(base/'tmp'), YIP_V2_HOME=str(base/'v2'), GIT_CONFIG_NOSYSTEM='1',
             GIT_AUTHOR_NAME='Fixture',GIT_AUTHOR_EMAIL='fixture@example.invalid',
             GIT_COMMITTER_NAME='Fixture',GIT_COMMITTER_EMAIL='fixture@example.invalid')
    def run(args, cwd=base, body=None):
        return subprocess.run(args,cwd=cwd,env=env,input=body,capture_output=True,check=True,timeout=90).stdout
    def pair(a,b,one=b'',two=b'',cwd=base,bcwd=None,late=0):
        with tempfile.TemporaryFile() as ai, tempfile.TemporaryFile() as bi:
            ai.write(one);ai.seek(0);bi.write(two);bi.seek(0)
            x=subprocess.Popen([binary,'modem',*a,'--session',str(base/'alice')],cwd=cwd,env=env,stdin=ai,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            time.sleep(late)
            y=subprocess.Popen([binary,'modem',*b,'--session',str(base/'bob')],cwd=bcwd or cwd,env=env,stdin=bi,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    xdone=pool.submit(x.communicate,timeout=45+late)
                    ydone=pool.submit(y.communicate,timeout=45)
                    xo,xe=xdone.result();yo,ye=ydone.result()
                assert (x.returncode,y.returncode)==(0,0),(a,b,xe,ye)
                return xo,yo
            finally:
                for proc in (x,y):
                    if proc.poll() is None:proc.kill()
                    proc.wait()
    try:
        run([binary,'line','create','studio'])
        for name in ('alice','bob','carol'):
            run([binary,'ext','add','studio',name]);run([binary,'ext','bind','studio',name,'--out',str(base/name)])
        def call(peer,subject,me):
            opened=run([binary,'pbx','call',peer,subject,'--session',str(base/me)],body=b'Ready for a transfer').decode()
            return opened.split()[1]
        # One stream for the whole run: its cached snapshot must follow the
        # journal, which changes nothing on the Line.
        stream=subprocess.Popen([binary,'switchboard','--snapshot-stream'],cwd=base,env=dict(env,YIP_SWITCHBOARD_PBX='studio'),
                                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        def board(cid):
            stream.stdin.write(json.dumps({'Selected':cid})+'\n');stream.stdin.flush()
            first=json.loads(stream.stdout.readline())
            assert not first['Error'] and first['TranscriptID']==cid,first['Error']
            rows=first['Transcript'].split('\n')
            assert len(rows)==len(first['TranscriptInks'])
            return {row:first['TranscriptInks'][i] for i,row in enumerate(rows)}
        def journal():
            path=base/'v2'/'modem'/'journal.jsonl'
            assert path.stat().st_mode&0o177==0
            return [json.loads(row) for row in path.read_text().splitlines()]
        cid=call('bob','Parcel','alice')
        data=os.urandom(150000);(base/'photo').write_bytes(data)
        a,b=pair(['send','bob','photo'],['receive','alice'])
        total=hashlib.sha256(data).hexdigest().encode()
        assert total in a and total in b
        drops=list((base/'v2'/'drops').glob('*.parcel'))
        assert len(drops)==1 and drops[0].read_bytes()==data and drops[0].stat().st_mode&0o177==0
        assert all(data[:128] not in f.read_bytes() for f in (base/'v2'/'engine').rglob('*') if f.is_file())
        print('Parcel bytes, receipt, private mode and absence from the relay store verified.',flush=True)
        records=journal()
        assert len(records)==2,records
        sent,got=sorted(records,key=lambda r:r['op']!='send')
        assert (sent['extension'],sent['peer'],sent['op'],sent['name'],sent['bytes'])==('alice','bob','send','photo',150000)
        assert (got['extension'],got['peer'],got['op'],got['name'])==('bob','alice','receive',drops[0].name)
        assert sent['sha256']==got['sha256']==total.decode() and not sent.get('error') and not got.get('error')
        # The receiver joins after the sender's first half-minute meeting has
        # expired; the sender's wait keeps offering it. Meanwhile carol waits
        # for a parcel nobody sends, and that ends in the journal as a failure.
        missed=call('carol','Nothing comes','alice')
        nobody=subprocess.Popen([binary,'modem','receive','alice','--session',str(base/'carol')],cwd=base,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        began=time.monotonic()
        a,b=pair(['send','bob','photo','--wait','90'],['receive','alice'],late=36)
        assert time.monotonic()-began>=36 and total in a and total in b
        nobody.communicate(timeout=30)
        assert nobody.returncode!=0
        print('A sender waiting with --wait met a receiver who came after its first meeting expired.',flush=True)
        failed=[r for r in journal() if r['extension']=='carol']
        assert len(failed)==1 and failed[0]['op']=='receive' and failed[0]['error'],failed
        rows=board(missed)
        assert any(row.startswith('carol · MODEM FAILED') and ink=='r' for row,ink in rows.items()),rows
        reply=os.urandom(65555)
        a,b=pair(['dial','bob','--proto','pipe:fixture'],['accept','alice','--proto','pipe:fixture'],data,reply)
        assert a==reply and b==data
        print('Both named pipe directions completed.',flush=True)
        for sub in ('source','receiver'):run(['git','init','-q','-b','main',sub])
        (base/'source'/'photo').write_bytes(data)
        run(['git','add','photo'],base/'source');run(['git','commit','-qm','photo'],base/'source')
        commit=run(['git','rev-parse','HEAD'],base/'source').strip()
        run(['git','clone','-q','--bare','source','export.git'])
        (base/'receiver'/'keep').write_text('untouched')
        pair(['export','bob',str(base/'export.git')],['fetch','alice','main'],cwd=base/'receiver')
        assert run(['git','rev-parse','refs/yip/alice/main'],base/'receiver').strip()==commit
        assert run(['git','show','refs/yip/alice/main:photo'],base/'receiver')==data
        assert (base/'receiver'/'keep').read_text()=='untouched' and not (base/'receiver'/'photo').exists()
        print('Git fetched the identical commit and binary into its private ref, preserving the working tree.',flush=True)
        assert not any('Offered branch' in row for row in board(cid))
        # offer exports one branch of the checkout it runs in, and nothing else.
        run(['git','switch','-qc','review'],base/'source')
        (base/'source'/'note').write_text('for review');run(['git','add','note'],base/'source');run(['git','commit','-qm','note'],base/'source')
        reviewed=run(['git','rev-parse','HEAD'],base/'source').strip()
        run(['git','switch','-q','main'],base/'source')
        (base/'source'/'secret').write_text('stays');run(['git','add','secret'],base/'source');run(['git','commit','-qm','secret'],base/'source')
        pair(['offer','bob','review'],['fetch','alice','review'],cwd=base/'source',bcwd=base/'receiver')
        assert run(['git','rev-parse','refs/yip/alice/review'],base/'receiver').strip()==reviewed
        heads=run(['git','for-each-ref','--format=%(objectname)','refs/yip/alice/'],base/'receiver').decode().split()
        secret=run(['git','rev-parse','main'],base/'source').strip().decode()
        assert secret not in heads and subprocess.run(['git','cat-file','-e',secret],cwd=base/'receiver',env=env).returncode!=0
        # Only the offered branch is within reach: asking for another fails.
        offer=subprocess.Popen([binary,'modem','offer','bob','review','--session',str(base/'alice')],cwd=base/'source',env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        other=subprocess.run([binary,'modem','fetch','alice','main','--session',str(base/'bob')],cwd=base/'receiver',env=env,capture_output=True,timeout=60)
        offer.communicate(timeout=60)
        assert other.returncode!=0 and subprocess.run(['git','cat-file','-e',secret],cwd=base/'receiver',env=env).returncode!=0
        assert not any((base/'tmp').iterdir()),list((base/'tmp').iterdir())
        print('offer exported one branch with its history and removed its export.',flush=True)
        rows=board(cid)
        modem=[row for row,ink in rows.items() if ' · MODEM · ' in row and ink=='y']
        assert any(r.startswith('alice · MODEM') for r in modem) and any(r.startswith('bob · MODEM') for r in modem),rows
        text='\n'.join(rows)
        for words in ('Sent photo to bob · 146.5 KiB','Received a parcel from alice as','Offered branch review to bob','Fetched branch review from alice into refs/yip/alice/review','Offered the Git export export.git to bob'):
            assert words in text,(words,text)
        print('The Board shows the transfers in the conversation of alice and bob.',flush=True)
    finally:
        if 'stream' in locals():
            stream.kill();stream.wait()
        run([binary,'pbx','stop'])
