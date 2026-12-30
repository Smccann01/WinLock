"""Use a disposable local X server for the existing Windows UI automation suite."""
import os,subprocess,time,tempfile,socket,signal
from pathlib import Path
def run(node,key,aws,send,here):
    tools=Path('/tmp/wl328/tools/usr')
    with tempfile.TemporaryDirectory() as home:
        env=dict(os.environ,PATH=str(tools/'local/sessionmanagerplugin/bin')+':'+str(tools/'bin')+':'+os.environ['PATH'])
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            port=str(sock.getsockname()[1])
        password=aws('ec2','get-password-data','--instance-id',node,'--priv-launch-key',str(key))['PasswordData']
        if not password:raise RuntimeError('Password not yet generated')
        procs=[]
        try:
            tunnel=subprocess.Popen(['aws','ssm','start-session','--region','us-east-1','--target',node,'--document-name','AWS-StartPortForwardingSession','--parameters','portNumber=3389,localPortNumber='+port],env=env,start_new_session=True,stdout=subprocess.DEVNULL)
            procs.append(tunnel)
            time.sleep(10)
            if tunnel.poll()!=None:raise RuntimeError('SSM tunnel unavailable')
            env.update(HOME=home,XDG_CONFIG_HOME=home)
            client=subprocess.Popen(['xvfb-run','-a','-s','-screen 0 1600x1000x24 -nolisten tcp','xfreerdp3','/v:127.0.0.1:'+port,'/u:Administrator','/cert:tofu','/from-stdin:force','/size:1600x1000','-clipboard','/log-level:ERROR'],env=env,start_new_session=True,stdin=subprocess.PIPE,stdout=subprocess.DEVNULL)
            procs.append(client)
            client.stdin.write((password+'\n').encode())
            client.stdin.close()
            time.sleep(50)
            if client.poll()!=None:raise RuntimeError('RDP connection failed')
            send(node,(here/'Desktop.ps1').read_text(),'desktop',710)
        finally:
            for p in reversed(procs):
                try:os.killpg(p.pid,signal.SIGTERM)
                except ProcessLookupError:pass
                p.wait(timeout=10)
