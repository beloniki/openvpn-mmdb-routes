import json, os, re, socket, tempfile, subprocess, time
from pathlib import Path
from collections import defaultdict

BEGIN='# BEGIN GENERATED DIRECT ROUTES'
END='# END GENERATED DIRECT ROUTES'

def cn(value):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}',value) or value == 'DEFAULT':
        raise ValueError(f'Invalid client CN: {value!r}')
    return value

def atomic(path, data):
    if path.is_symlink(): raise ValueError(f'Symlink refused: {path}')
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.routes-')
    try:
        with os.fdopen(fd,'w') as f:
            if path.exists():
                st=path.stat(); os.fchmod(f.fileno(),st.st_mode & 0o777); os.fchown(f.fileno(),st.st_uid,st.st_gid)
            else: os.fchmod(f.fileno(),0o644)
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def split_block(text):
    lines=text.splitlines(keepends=True)
    a=[i for i,x in enumerate(lines) if x.strip()==BEGIN]; b=[i for i,x in enumerate(lines) if x.strip()==END]
    if not a and not b: return text,''
    if len(a)!=1 or len(b)!=1 or a[0]>=b[0]: raise ValueError('Malformed generated CCD block')
    return ''.join(lines[:a[0]]+lines[b[0]+1:]), ''.join(lines[a[0]+1:b[0]])

def targets(rule,groups,known):
    def expand(items):
        if isinstance(items,str): items=[items]
        out=set()
        for x in items:
            if x.startswith('@'):
                if x[1:] not in groups: raise ValueError(f'Unknown group {x}')
                out.update(cn(v) for v in groups[x[1:]])
            else: out.add(cn(x))
        return out
    spec=rule.get('clients','all')
    if spec=='all' or spec==['all']: return None
    if isinstance(spec,dict):
        inc=spec.get('include',[]); exc=expand(spec.get('exclude',[]))
        if inc=='all' or inc==['all']:
            # Explicit inventory required: unknown clients do not receive this rule.
            if not known: raise ValueError('clients: all with exclusions requires settings.clients inventory')
            return set(known)-exc
        return expand(inc)-exc
    return expand(spec)

class Management:
    def __init__(self, cfg): self.cfg=cfg
    def __enter__(self):
        c=self.cfg; timeout=float(c.get('timeout',10))
        if c.get('transport','tcp')=='unix':
            self.sock=socket.socket(socket.AF_UNIX); self.sock.settimeout(timeout); self.sock.connect(c['socket'])
        else:
            self.sock=socket.create_connection((c.get('host','127.0.0.1'),int(c.get('port',8989))),timeout)
        self.file=self.sock.makefile('rb'); self.timeout=timeout
        try:
            if c.get('password_file'):
                password=Path(c['password_file']).read_text().strip(); self.send(password); self.reply()
            return self
        except Exception:
            self.__exit__(None,None,None); raise
    def __exit__(self,*args): self.file.close(); self.sock.close()
    def send(self,cmd):
        if '\n' in cmd or '\r' in cmd: raise ValueError('Invalid management command')
        self.sock.sendall((cmd+'\n').encode())
    def reply(self,end=False):
        deadline=time.monotonic()+self.timeout; lines=[]
        while time.monotonic()<deadline:
            self.sock.settimeout(max(.01,deadline-time.monotonic())); raw=self.file.readline(65536)
            if not raw: raise ConnectionError('Management EOF')
            line=raw.decode(errors='replace').strip()
            if line.startswith('ERROR:'): raise RuntimeError(line)
            if line.startswith('>'): continue
            if line=='END' or (not end and line.startswith('SUCCESS:')): return lines
            lines.append(line)
        raise TimeoutError('Management response timeout')
    def connected(self):
        self.send('status 3'); return {x.split('\t')[1] for x in self.reply(True) if x.startswith('CLIENT_LIST\t')}
    def kill(self,name): self.send('kill '+cn(name)); self.reply()

def apply_pending(settings,state_path,global_changed,changed):
    state=json.loads(state_path.read_text()) if state_path.exists() else {'restart':False,'clients':[]}
    state['restart'] |= global_changed; state['clients']=sorted(set(state['clients'])|set(changed))
    atomic(state_path,json.dumps(state)+'\n')
    m=settings.get('management',{}); service=settings.get('systemd',{}).get('service','openvpn-server@server.service')
    if state['restart']:
        if not m.get('restart_on_global_changes',True): print('[PENDING] Global restart disabled'); return
        subprocess.run(['systemctl','restart',service],check=True); state={'restart':False,'clients':[]}; atomic(state_path,json.dumps(state)+'\n'); return
    if not state['clients'] or not m.get('enabled',False) or not m.get('reconnect_changed_clients',True): return
    with Management(m) as mg:
        online=mg.connected()
        for name in list(state['clients']):
            if name in online: mg.kill(name); print(f'[MANAGEMENT] disconnected {name}')
            state['clients'].remove(name); atomic(state_path,json.dumps(state)+'\n')
