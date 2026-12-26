import socket, ipaddress, hashlib, shlex, time
from pathlib import Path
from collections import defaultdict
from functools import lru_cache
DNS_STATS=defaultdict(lambda:[0,0,0.0])
DNS_CONFIG={}
@lru_cache(maxsize=None)
def resolve(domain, resolver='system'):
    start=time.perf_counter()
    if resolver=='system':
        addresses={x[4][0] for x in socket.getaddrinfo(domain,None,socket.AF_INET,socket.SOCK_STREAM)}
    else:
        import dns.resolver
        try: servers=[str(ipaddress.ip_address(resolver))]
        except ValueError: servers=resolve(resolver,'system')
        r=dns.resolver.Resolver(configure=False); r.nameservers=servers
        r.timeout=float(DNS_CONFIG.get('timeout',3)); r.lifetime=float(DNS_CONFIG.get('lifetime',10))
        try: addresses={x.address for x in r.resolve(domain,'A',search=False)}
        except Exception:
            if not DNS_CONFIG.get('fallback_to_system',False): raise
            addresses=set(resolve(domain,'system'))
    if not addresses: raise ValueError(f'No IPv4 addresses for {domain} via {resolver}')
    s=DNS_STATS[resolver]; s[0]+=1; s[1]+=len(addresses); s[2]+=time.perf_counter()-start
    return sorted(addresses,key=ipaddress.IPv4Address)

def group_resolver(rule, group_specs, client):
    spec=rule.get('clients','all'); inc=spec.get('include',[]) if isinstance(spec,dict) else spec
    if isinstance(inc,str): inc=[inc]
    found={g['resolver'] for name,g in group_specs.items() if isinstance(g,dict) and g.get('enabled',True) and 'resolver' in g and client in g.get('clients',[]) and ('@'+name in inc or 'all' in inc or client in inc)}
    if len(found)>1: raise ValueError(f'Conflicting group resolvers for {client}')
    return next(iter(found),None)

def directives(section):
    out=[]
    for key,values in section.get('options',{}).items():
        if not isinstance(values,list): values=[values]
        for value in values:
            if value is False: continue
            if value is True or value is None: line=key
            elif key in ('push','push-remove'): line=key+' "'+str(value).replace('\\','\\\\').replace('"','\\"')+'"'
            else: line=key+' '+str(value)
            out.append(line)
    out.extend(section.get('directives',[]))
    for line in out:
        if not isinstance(line,str) or not line.strip() or any(c in line for c in '\r\n\x00') or line.lstrip().startswith(('#',';')): raise ValueError(f'Invalid CCD directive: {line!r}')
        shlex.split(line)
    return out

def expand_config(lines, seen=()):
    result=[]; hashes=[]
    for line in lines:
        args=shlex.split(line,comments=True)
        if not args: continue
        if args[0]=='config':
            if len(args)!=2 or not Path(args[1]).is_absolute(): raise ValueError('CCD config requires absolute path')
            p=Path(args[1]).resolve()
            if p in seen: raise ValueError(f'CCD config cycle: {p}')
            data=p.read_bytes(); hashes.append(hashlib.sha256(data).hexdigest())
            child,more=expand_config(data.decode().splitlines(),seen+(p,)); result.extend(child); hashes.extend(more)
        else: result.append(line)
    return result,hashes
