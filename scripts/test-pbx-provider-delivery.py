"""Drive the project MCPs, Claude's asyncRewake hooks and Antigravity's listener in a private PBX."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(dir='/tmp', prefix='pbxr-') as tmp, ExitStack() as stack:
    root = Path(tmp).resolve()
    env = dict(os.environ, HOME=str(root), YIP_V2_HOME=str(root/'v2'), YIP_HOME=str(root/'v1'))
    env.pop('YIP_PBX_SESSION', None)
    env.pop('YIP_LDR_DIR', None)

    def cli(*args, body=''):
        proc = subprocess.run([binary, 'pbx', *args], cwd=root, env=env, input=body,
                              capture_output=True, text=True, timeout=40)
        assert proc.returncode == 0, (args,proc.stderr)
        return proc.stdout.strip()

    def child(cmd, cwd, environment):
        p = subprocess.Popen(cmd, cwd=cwd, env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
        def close():
            if p.poll() is None:
                p.terminate()
            p.communicate(timeout=10)
        stack.callback(close)
        return p

    def request(p, method, params):
        p.stdin.write(json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params))+'\n')
        p.stdin.flush()
        result = json.loads(p.stdout.readline())
        assert 'error' not in result, result
        return result['result']

    cli('start')
    stack.callback(cli, 'stop')
    cli('line','create','test')
    cli('ext','add','test','alice')
    cli('ext','bind','test','alice','--out',str(root/'alice.session'))
    for provider,name in [('agy','carbon'),('claude-rewake','fable')]:
        repo = root/("checkout with spaces "+name)
        repo.mkdir()
        setup = ['ext','setup','test',name,'--provider',provider,'--workspace',str(repo)]
        plan = cli(*setup,'--preview').splitlines()[0].split()[1]
        cli(*setup,'--expect',plan)
        cli(*setup,'--expect',plan)
        if provider == 'agy':
            plugin = repo/'.agents/plugins/yip'
            if shutil.which('agy'):
                subprocess.run(['agy','plugin','validate','--json',str(plugin)],env=env,cwd=repo,check=True,timeout=20)
            config = plugin/'mcp_config.json'
        else:
            config = repo/'.mcp.json'
        entry = json.loads(config.read_text())['mcpServers']['yip']
        agent = child([entry['command'], *entry['args']],repo,dict(env, **{'YIP_V2_HOME':entry['env']['YIP_V2_HOME']}))
        request(agent,'initialize',{'protocolVersion':'2024-11-05','capabilities':{}})
        def tool(name,**args):
            result=request(agent,'tools/call',dict(name=name,arguments=args))
            assert not result.get('isError'),result
            return result['content'][0]['text']
        welcome = tool('ring')
        listener_env=env.copy()
        if provider=='agy':
            command=welcome.splitlines()[-1]
            # agentapi is the simulated transport. The plugin and MCP are real.
            receiver=root/'agentapi'
            receiver.write_text("""#!/bin/sh
set -eu
receipt=$(mktemp "${TRIAL_RECEIPT}.XXXXXX")
printf '%s\\n' "$@" > "$receipt"
mv "$receipt" "$TRIAL_RECEIPT"
""")
            receiver.chmod(0o700)
            dest=root/'incoming'
            conv='9e409614-1234-4556-b800-7c99389142e2'
            listener_env.update(ANTIGRAVITY_LS_ADDRESS='fixture',ANTIGRAVITY_CONVERSATION_ID=conv,
                                TRIAL_RECEIPT=str(dest),PATH=str(root)+os.pathsep+env['PATH'])
        else:
            hooks=json.loads((repo/'.claude/settings.local.json').read_text())['hooks']
            assert len(hooks['Stop'])==len(hooks['SessionStart'])==1
            handler=hooks['SessionStart'][0]['hooks'][0]
            assert handler['asyncRewake'] and hooks['Stop'][0]['hooks'][0]==handler
            command=handler['command']
        # Invoke the exact shell command presented to the assistant or generated for Claude.
        listener=child(['/bin/sh','-c',command],repo,listener_env)
        if provider=='agy':
            assert 'connected' in listener.stdout.readline()
        else:
            time.sleep(.5)
        assert listener.poll() is None
        cli('call',name,'Workstation check','--session',str(root/'alice.session'),body='Is the new Ringer there?')
        if provider=='agy':
            deadline=time.monotonic()+15
            while not dest.exists() and time.monotonic()<deadline:
                time.sleep(.1)
            notice=dest.read_text()
            assert conv in notice
        else:
            _,notice=listener.communicate(timeout=15)
            assert listener.returncode==2, notice
        assert 'CALL_OPEN' in notice,notice
        delivery=tool('deliveries').splitlines()[0].split()
        assert delivery[0] in notice
        assert 'new Ringer' in tool('read',call=delivery[3])
        tool('delivery_ack',id=delivery[0])
        assert delivery[0] not in tool('deliveries')
        cli('ext','unbind','test',name)
        if provider=='agy':
            listener.wait(timeout=12)
        stale=request(agent,'tools/call',dict(name='ring',arguments={}))
        assert stale['isError']
    print('PASS: checkout setup and replay, project MCP discovery, Antigravity listener, Claude asyncRewake, addressed receipts and stale session rejection.')
