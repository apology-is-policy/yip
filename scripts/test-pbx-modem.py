"""Pair real Modem commands in an isolated offline PBX."""
from concurrent.futures import ThreadPoolExecutor
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

ap=argparse.ArgumentParser()
ap.add_argument('binary',type=Path)
binary=str(ap.parse_args().binary.resolve())
with tempfile.TemporaryDirectory(dir='/tmp',prefix='ym-') as temp:
    base=Path(temp)
    env=dict(os.environ, HOME=temp, YIP_V2_HOME=str(base/'v2'), GIT_CONFIG_NOSYSTEM='1',
             GIT_AUTHOR_NAME='Fixture',GIT_AUTHOR_EMAIL='fixture@example.invalid',
             GIT_COMMITTER_NAME='Fixture',GIT_COMMITTER_EMAIL='fixture@example.invalid')
    def run(args, cwd=base, body=None):
        return subprocess.run(args,cwd=cwd,env=env,input=body,capture_output=True,check=True,timeout=90).stdout
    def pair(a,b,one=b'',two=b'',cwd=base):
        with tempfile.TemporaryFile() as ai, tempfile.TemporaryFile() as bi:
            ai.write(one);ai.seek(0);bi.write(two);bi.seek(0)
            x=subprocess.Popen([binary,'modem',*a,'--session',str(base/'alice')],cwd=cwd,env=env,stdin=ai,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            y=subprocess.Popen([binary,'modem',*b,'--session',str(base/'bob')],cwd=cwd,env=env,stdin=bi,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    xdone=pool.submit(x.communicate,timeout=45)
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
        for name in ('alice','bob'):
            run([binary,'ext','add','studio',name]);run([binary,'ext','bind','studio',name,'--out',str(base/name)])
        data=os.urandom(150000);(base/'photo').write_bytes(data)
        a,b=pair(['send','bob','photo'],['receive','alice'])
        total=hashlib.sha256(data).hexdigest().encode()
        assert total in a and total in b
        drops=list((base/'v2'/'drops').glob('*.parcel'))
        assert len(drops)==1 and drops[0].read_bytes()==data and drops[0].stat().st_mode&0o177==0
        assert all(data[:128] not in f.read_bytes() for f in (base/'v2'/'engine').rglob('*') if f.is_file())
        print('Parcel bytes, receipt, private mode and absence from the relay store verified.',flush=True)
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
    finally:
        run([binary,'pbx','stop'])
