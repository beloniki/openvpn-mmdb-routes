#!/usr/bin/env python3
import argparse, ipaddress, os, re, shutil, sys, tempfile
from pathlib import Path
import yaml
try: import maxminddb
except ImportError: maxminddb=None
import csv, time, json
from client_routes import cn, targets, split_block, atomic, apply_pending, BEGIN, END
from collections import defaultdict
import fcntl

OPENVPN_DIR = Path("/etc/openvpn/server")
RULES_DIR = Path("/etc/openvpn/direct-routes.d")
DATABASE_DIR = Path("/etc/openvpn/mmdb")
OUT_DIR = OPENVPN_DIR / "direct-routes"
INDEX_FILE = OPENVPN_DIR / "direct-routes.conf"
ASN_MMDB = DATABASE_DIR / "asn.mmdb"
CSV_DATABASES={}
CONFIG_EXTENSIONS = {".conf", ".ovpn"}

PUSH_RE = re.compile(r'^\s*push\s+["\']route\s+(?P<net>\d+(?:\.\d+){3})(?:\s+(?P<mask>\d+(?:\.\d+){3}))?(?:\s+(?P<gw>[^\s"\']+))?')
ROUTE_RE = re.compile(r'^\s*route\s+(?P<net>\d+(?:\.\d+){3})(?:\s+(?P<mask>\d+(?:\.\d+){3}))?(?:\s+(?P<gw>[^\s#;]+))?')

def log(s=""): print(s, flush=True)
def warn(s): print("WARNING:", s, file=sys.stderr, flush=True)
def listify(x): return x if isinstance(x,list) else [x]

def value_match(actual, wanted, mode="exact"):
    if actual is None: return False
    vals = actual if isinstance(actual, list) else [actual]
    wants = wanted if isinstance(wanted, list) else [wanted]
    for a in vals:
        a = str(a)
        for w in wants:
            w = str(w)
            if mode == "exact" and a.casefold() == w.casefold(): return True
            if mode == "contains" and w.casefold() in a.casefold(): return True
            if mode == "regex" and re.search(w, a, re.I): return True
    return False

from extensions import resolve as resolve_ipv4, DNS_STATS, DNS_CONFIG, group_resolver, directives, expand_config

def parse_route(line):
    s=line.strip()
    if not s or s[0] in "#;": return None
    m=PUSH_RE.search(s) or ROUTE_RE.search(s)
    if not m: return None
    try:
        n=ipaddress.ip_network(f"{m.group('net')}/{m.group('mask')}" if m.group('mask') else f"{m.group('net')}/32", strict=False)
    except ValueError: return None
    return (n, m.group("gw"))

def skip_dir(name):
    return name=="cache" or name.endswith(".bak") or name.endswith(".new") or name.startswith(".")

def registry(ccd_dir):
    out=[]
    for r, dirs, files in os.walk(OPENVPN_DIR):
        rp=Path(r)
        if rp.resolve()==ccd_dir.resolve(): dirs[:]=[]; continue
        try:
            rp.resolve().relative_to(OUT_DIR.resolve()); dirs[:]=[]; continue
        except ValueError: pass
        dirs[:]=[d for d in dirs if not skip_dir(d) and d not in ("direct-sites","direct-prefix-sites")]
        for f in files:
            p=rp/f
            if p.suffix.lower() not in CONFIG_EXTENSIONS or p==INDEX_FILE: continue
            try:
                for line in p.read_text(errors="ignore").splitlines():
                    x=parse_route(line) if PUSH_RE.match(line) else None
                    if x: out.append((x[0],x[1],str(p)))
            except OSError as e: warn(f"{p}: {e}")
    return out

def enabled(obj):
    v=obj.get('enabled',True)
    if type(v) is not bool: raise ValueError('enabled must be boolean')
    return v

def load_configuration():
    rules=[]; settings={}; groups={}; policies=[]; ccd_rules=[]; group_specs={}
    for p in sorted(list(RULES_DIR.glob('*.yaml'))+list(RULES_DIR.glob('*.yml'))):
        t=time.perf_counter(); doc=yaml.safe_load(p.read_text()) or {}
        if not enabled(doc): log(f'[DISABLED FILE] {p}'); continue
        cfg=doc.get('settings',{})
        if enabled(cfg): settings.update(cfg)
        for name,group in doc.get('groups',{}).items():
            group_specs[name]=group
            groups[name]=group if isinstance(group,list) else group.get('clients',[]) if enabled(group) else []
        for entry in doc.get('ccd',[]):
            if enabled(entry): ccd_rules.append(entry)
        for policy in doc.get('policies',[]):
            if enabled(policy): policies.append(policy)
        for i,r in enumerate(doc.get('routes',[]),1):
            if not enabled(r): log(f'[DISABLED RULE] {p}:{i}'); continue
            r=dict(r); r['_source']=p; r['_index']=i; r['_file_resolver']=doc.get('resolver')
            r['selectors']=[x for x in r.get('selectors',[]) if enabled(x)]
            rules.append(r)
        log(f'[YAML LOAD] {p}: time={time.perf_counter()-t:.3f}s')
    return rules,settings,groups,policies,ccd_rules,group_specs

def gateway(value):
    if value not in ('net_gateway','vpn_gateway'): raise ValueError(f'Invalid gateway: {value}')
    return value

def boolean(value):
    if type(value) is not bool: raise ValueError('redirect_gateway must be boolean')
    return value

def network_values(values,resolver="system"):
    for value in listify(values):
        x=str(value)
        try: n=ipaddress.ip_network(x,strict=False)
        except ValueError:
            if '/' in x or not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9.])?',x) or re.fullmatch(r'[0-9.]+',x): raise ValueError(f'Invalid network: {x}')
            for ip in resolve_ipv4(x.lower().rstrip('.'),resolver): yield ipaddress.IPv4Network(ip)
        else:
            if n.version!=4 or n.prefixlen==0: raise ValueError(f'Unsupported route {n}')
            yield n

def optimize(pairs, inherited=()):
    # Conservative: only collapse when all effective routes have one gateway.
    # With mixed policies retain original specificity, including same-gateway descendants.
    base={}; own={}
    for n,g in inherited:
        if n in base and base[n]!=g: raise ValueError(f"Inherited gateway conflict: {n}")
        base[n]=g
    for n,g in pairs:
        if n.version!=4 or n.prefixlen==0: raise ValueError(f'Unsupported route {n}')
        if (n in base and base[n]!=g) or (n in own and own[n]!=g): raise ValueError(f'Gateway conflict: {n}')
        own[n]=g
    if not base and len(set(own.values()))==1 and own:
        g=next(iter(own.values())); own={n:g for n in ipaddress.collapse_addresses(own)}
        if any(n.prefixlen==0 for n in own): raise ValueError('Aggregation produced default route; use redirect_gateway')
        # Do not discard routes merely covered by external configuration.
    return {(n,g) for n,g in own.items() if base.get(n)!=g}

REDIRECT='push "redirect-gateway def1"'
REMOVE='push-remove redirect-gateway'

def has_redirect(path):
    return path.exists() and any(x.strip()==REDIRECT for x in path.read_text().splitlines())

def apply_excludes(networks, excludes):
    ex=[ipaddress.ip_network(str(x),strict=False) for x in excludes]
    out=set(networks)
    for e in ex:
        new=set()
        for n in out:
            if not n.overlaps(e): new.add(n); continue
            if n.subnet_of(e): continue
            if e.subnet_of(n): new.update(n.address_exclude(e)); continue
            new.add(n)
        out=new
    return out

def prepare(rules):
    jobs=defaultdict(list); results={}; timings={}; counts={}
    reader=None
    try:
        for i,rule in enumerate(rules):
            if not rule.get("enabled",True): continue
            for j,sel in enumerate(rule.get("selectors",[])):
                key=(i,j); start=time.perf_counter(); results[key]=[]; typ=sel["type"]
                if typ in ("site_network","site_asn"):
                    if reader is None:
                        if maxminddb is None: raise RuntimeError("Install maxminddb for site selectors")
                        reader=maxminddb.open_database(str(ASN_MMDB))
                    wanted=set()
                    for domain in listify(sel["domains"]):
                        for ip in resolve_ipv4(domain,sel.get("resolver","system")):
                            rec,plen=reader.get_with_prefix_len(ip)
                            if not rec: raise ValueError(f"No ASN record for {ip}")
                            if typ=="site_network": results[key].append(ipaddress.ip_network(f"{ip}/{plen}",strict=False))
                            else: wanted.add(rec["autonomous_system_number"])
                    if typ=="site_asn": jobs["ASN"].append((key,lambda r,w=wanted: int(r["asn"] or 0) in w))
                elif typ=="network": results[key]=list(network_values(sel["values"],sel.get("resolver","system")))
                elif typ=="asn":
                    wanted={int(str(x).upper().removeprefix("AS")) for x in listify(sel["values"])}
                    jobs["ASN"].append((key,lambda r,w=wanted:int(r["asn"] or 0) in w))
                elif typ=="asn_organization":
                    jobs["ASN"].append((key,lambda r,s=sel:value_match(r["organization"],s["values"],s.get("match","exact"))))
                elif typ in ("country","continent","city","subdivision","geo"):
                    spec=dict(sel)
                    if typ!="geo": spec[typ]=sel["values"]
                    fields=[k for k in ("country","continent","city","subdivision","timezone","city_geoname_id") if k in spec]
                    if not fields: raise ValueError("Empty geo selector")
                    def match(r,s=spec,fs=fields):
                        for k in fs:
                            vals=[r.get(k,"")]
                            if k=="city": vals+=list(json.loads(r.get("city_names") or "{}").values())
                            if k=="subdivision": vals=[r.get("subdivision1",""),r.get("subdivision2","")]+list(json.loads(r.get("subdivision_names") or "[]"))
                            if not value_match(vals,s[k],s.get("match","exact") if k in ("city","subdivision") else "exact"): return False
                        return True
                    jobs["City" if any(k not in ("country","continent") for k in fields) else "Country"].append((key,match))
                else: raise ValueError(f"Unknown selector {typ}")
                timings[key]=time.perf_counter()-start
        for db,items in jobs.items():
            path=CSV_DATABASES.get(db,DATABASE_DIR/f"{db.lower()}.csv"); start=time.perf_counter(); rows=matched=0
            with path.open(newline="",encoding="utf-8-sig") as f:
                for row in csv.DictReader(f):
                    rows+=1; hit=False; net=None
                    for key,fn in items:
                        t=time.perf_counter()
                        if fn(row):
                            if net is None: net=ipaddress.ip_network(row["network"],strict=True)
                            if net.version==4: results[key].append(net); hit=True
                        timings[key]+=time.perf_counter()-t
                    matched+=hit
            log(f"[CSV] {path.name}: rows={rows:,} matched={matched:,} time={time.perf_counter()-start:.3f}s")
    finally:
        if reader: reader.close()
    return results,timings

def route_set(path):
    return { (n,g) for p in path.glob("*.conf") for line in p.read_text().splitlines() if (v:=parse_route(line)) for n,g in [v] }

def main():
    start=time.perf_counter(); ap=argparse.ArgumentParser(); ap.add_argument("--check",action="store_true"); ap.add_argument("--dry-run",action="store_true"); ap.add_argument("--diff",action="store_true"); args=ap.parse_args()
    rules,settings,groups,policies,ccd_rules,group_specs=load_configuration()
    global ASN_MMDB
    database=settings.get('database',{}); base=Path(settings.get('database_dir',DATABASE_DIR)); mm=Path(database.get('mmdb_dir',base)); csvdir=Path(database.get('csv_dir',base))
    def dbpath(db,kind,folder): return folder / database.get('databases',{}).get(db.lower(),{}).get(kind,f'{db.lower()}.{kind}')
    ASN_MMDB=dbpath('ASN','mmdb',mm)
    CSV_DATABASES.update({db:dbpath(db,'csv',csvdir) for db in ('ASN','Country','City')})
    DNS_CONFIG.clear(); DNS_CONFIG.update(settings.get('dns',{})); DNS_STATS.clear(); resolve_ipv4.cache_clear()
    ccd=Path(settings.get('ccd_dir',str(OPENVPN_DIR/'ccd')))
    known={cn(x) for x in settings.get('clients',[])}
    default=gateway(settings.get('default_policy','net_gateway'))
    redirect=boolean(settings.get('redirect_gateway',False))
    scopes={i:targets(r,groups,known) for i,r in enumerate(rules)}
    client_policies=defaultdict(dict)
    for policy in policies:
        scope=targets(policy,groups,known)
        if scope is None: raise ValueError('Individual policy requires explicit clients')
        for client in scope:
            for key,validator in [('default_policy',gateway),('redirect_gateway',boolean)]:
                if key not in policy: continue
                value=validator(policy[key]); dest=client_policies[client]
                if key in dest and dest[key]!=value: raise ValueError(f'Conflicting policy for {client}: {key}')
                dest[key]=value
    # Split rules by effective resolver only when necessary.
    expanded=[]
    for i,rule in enumerate(rules):
        scope=scopes[i]; buckets=defaultdict(list)
        for client in sorted(scope) if scope is not None else [None]:
            resolver=rule.get('resolver') or (group_resolver(rule,group_specs,client) if client else None) or rule.get('_file_resolver') or settings.get('resolver','system')
            buckets[resolver].append(client)
        for resolver,members in buckets.items():
            copy=dict(rule); copy['_resolver']=resolver; copy['selectors']=[dict(sel,resolver=sel.get('resolver',resolver)) for sel in rule['selectors']]
            if scope is not None: copy['clients']=members
            expanded.append(copy)
    rules=expanded; scopes={i:targets(r,groups,known) for i,r in enumerate(rules)}
    ccd_options=defaultdict(list)
    for entry in ccd_rules:
        scope=targets(entry,groups,known)
        if scope is None: raise ValueError('CCD requires explicit clients')
        for client in scope: ccd_options[client].extend(directives(entry))
    results,timings=prepare(rules)
    if args.check: args.dry_run=True
    reg=registry(ccd); stage=Path(tempfile.mkdtemp(prefix=".direct-routes.",dir=OPENVPN_DIR)); generated=[]; total_raw=total_unique=total_ex=total_agg=0; grouped=defaultdict(set); custom=defaultdict(lambda:defaultdict(set)); file_times=defaultdict(float)
    try:
        for i,rule in enumerate(rules):
            if not rule.get("enabled",True): continue
            t=time.perf_counter(); name=rule.get("name") or f"rule-{i}"; gw= gateway(rule.get("gateway",default))

            raw=[]; raw_count=0; lookup=0
            for j,sel in enumerate(rule.get("selectors",[])):
                part=results[i,j]; raw_count+=len(part); lookup+=timings[i,j]; st=time.perf_counter(); filtered=apply_excludes(part,sel.get("exclude",[])); raw.extend(filtered)
                log(f"  [SELECTOR] {name}/{j+1} {sel['type']}: raw={len(part):,} filtered={len(filtered):,} time={timings[i,j]+time.perf_counter()-st:.3f}s")
            extra=list(network_values(rule.get("include",[]),rule.get("_resolver","system"))); raw.extend(extra); raw_count+=len(extra)
            unique=set(raw); filtered=apply_excludes(unique,rule.get("exclude",[])); agg=sorted(filtered); 
            if scopes[i] is None: grouped[gw].update(agg)
            else:
                for client in scopes[i]: custom[client][gateway(rule.get("gateway",client_policies[client].get("default_policy",default)))].update(agg)
            total_raw+=raw_count; total_unique+=len(unique); total_ex+=len(filtered); total_agg+=len(agg); elapsed=lookup+time.perf_counter()-t; file_times[str(rule["_source"])]+=elapsed
            log(f"[RULE] {name}: raw={raw_count:,} unique={len(unique):,} after_exclude={len(filtered):,} aggregated={len(agg):,} time={elapsed:.3f}s")
        for f,t in file_times.items(): log(f"[YAML] {f}: attributed time={t:.3f}s")
        # External pushed routes participate in conflict checks; omitted gateway means VPN.
        external={(n,g or 'vpn_gateway') for n,g,_ in reg}
        raw_global={(n,g) for g,nets in grouped.items() for n in nets}
        existing={p.name for p in ccd.iterdir() if p.is_file() and not p.name.startswith('.') and BEGIN in p.read_text(errors='replace')} if ccd.exists() else set()
        clients=set(custom)|existing|set(client_policies)|set(ccd_options)
        # Client exceptions can depend on global specificity. Preserve it whenever CCD routes exist.
        if clients or (ccd.exists() and any(ccd.iterdir())):
            optimize(raw_global,external) # validate, but do not collapse
            new=raw_global-external
        else: new=optimize(raw_global,external)
        global_count=len(new); final=len(new); generated=['routes-0.conf']
        (stage/generated[0]).write_text(''.join(f'push "route {n.network_address} {n.netmask} {g}"\n' for n,g in sorted(new)))
        old=route_set(OUT_DIR); old_redirect=has_redirect(INDEX_FILE)
        changed=old!=new or old_redirect!=redirect or not INDEX_FILE.exists()
        plans={}; changed_clients=[]
        for client in sorted(clients):
            cn(client); p=ccd/client; ct=time.perf_counter()
            if p.is_symlink(): raise ValueError(f'Symlink refused: {p}')
            manual,previous=split_block(p.read_text() if p.exists() else '')
            if not p.exists() and (ccd/'DEFAULT').exists(): raise ValueError('CCD DEFAULT exists: create explicit client config first')
            if any(re.match(r'\s*(push-reset|push-remove|push\s+["\']redirect-gateway)',line) for line in manual.splitlines()): raise ValueError(f'Unsupported manual push policy in {p}')
            manual_routes={(v[0],v[1] or 'vpn_gateway') for line in manual.splitlines() if PUSH_RE.match(line) and (v:=parse_route(line))}
            inherited=external|new|manual_routes
            optimize(inherited) # validate effective exact conflicts
            routes=optimize({(n,g) for g,nets in custom[client].items() for n in nets},inherited)
            cr=client_policies[client].get('redirect_gateway',redirect)
            directive=REDIRECT if cr and not redirect else REMOVE if redirect and not cr else ''
            options=list(dict.fromkeys(ccd_options[client])); effective,hashes=expand_config(options)
            # Refuse ambiguous push ordering rather than silently changing policy.
            if any(re.match(r'\s*(push-reset|push-remove|push\s+["\']redirect-gateway)',line) for line in effective):
                raise ValueError(f'CCD push policy conflicts with generated policy for {client}')
            option_routes={(v[0],v[1] or 'vpn_gateway') for line in effective if PUSH_RE.match(line) and (v:=parse_route(line))}
            optimize(inherited|routes|option_routes)
            for key in ('ifconfig-push','ifconfig-ipv6-push','vlan-pvid'):
                vals={line.strip() for line in manual.splitlines()+effective if line.strip().split()[:1]==[key]}
                if len(vals)>1: raise ValueError(f'Conflicting {key} for {client}')
            block=''.join(line+'\n' for line in options)+''.join('# config-sha256 '+h+'\n' for h in hashes)+(directive+'\n' if directive else '')+''.join(f'push "route {n.network_address} {n.netmask} {g}"\n' for n,g in sorted(routes))
            differs=previous!=block
            if differs:
                changed_clients.append(client)
                plans[p]=manual+('' if not manual or manual.endswith('\n') else '\n')+(BEGIN+'\n'+block+END+'\n' if block else '')
            log(f'[CLIENT] {client}: redirect={cr} global={len(new)} custom={len(routes)} changed={differs} time={time.perf_counter()-ct:.3f}s')
        log(f'[POLICY] default={default} redirect={redirect} direct={sum(g=="net_gateway" for n,g in new)} vpn={sum(g=="vpn_gateway" for n,g in new)}')
        log(f'[DNS] {resolve_ipv4.cache_info()}')
        for resolver,(queries,addresses,elapsed) in DNS_STATS.items(): log(f'[DNS RESOLVER] {resolver}: queries={queries} addresses={addresses} time={elapsed:.3f}s')
        log(f"[TOTAL] raw={total_raw:,} unique_per_rule={total_unique:,} after_exclude={total_ex:,} local_aggregation={total_agg:,} global_aggregation={global_count:,} final={final:,}")
        log(f"[DIFF] added={len(new-old):,} removed={len(old-new):,} changed={changed}")
        if args.diff:
            for sign,items in (("+",new-old),("-",old-new)):
                for n,g in sorted(items,key=lambda x:(x[0],str(x[1]))): log(f"{sign} {n} {g}")
        if changed and not args.dry_run:
            backup=OUT_DIR.with_name(OUT_DIR.name+".bak")
            if backup.exists(): shutil.rmtree(backup)
            if OUT_DIR.exists(): os.rename(OUT_DIR,backup)
            try:
                os.rename(stage,OUT_DIR); tmp=INDEX_FILE.with_suffix(".tmp"); tmp.write_text("# generated\n"+(REDIRECT+"\n" if redirect else "")+"\n".join(f"config {OUT_DIR/x}" for x in generated)+"\n"); os.replace(tmp,INDEX_FILE)
            except Exception:
                if OUT_DIR.exists(): shutil.rmtree(OUT_DIR)
                if backup.exists(): os.rename(backup,OUT_DIR)
                raise
        if not args.dry_run:
            if plans: ccd.mkdir(parents=True,exist_ok=True)
            for p,content in plans.items(): atomic(p,content)
            if changed or changed_clients or (OPENVPN_DIR/'.direct-routes-pending.json').exists():
                apply_pending(settings,OPENVPN_DIR/'.direct-routes-pending.json',changed,changed_clients)
        log(f"[TOTAL TIME] {time.perf_counter()-start:.3f}s")
        return 0
    finally: shutil.rmtree(stage,ignore_errors=True)

if __name__=="__main__":
    with (OPENVPN_DIR/".direct-routes.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        sys.exit(main())
