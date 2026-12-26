#!/usr/bin/env python3
import argparse,csv,ipaddress,json
from pathlib import Path
import maxminddb

def nested(d,*keys):
    for k in keys:
        if not isinstance(d,dict): return None
        d=d.get(k)
    return d

def main():
    p=argparse.ArgumentParser(description="Export IPv4 records from MMDB to flat CSV")
    p.add_argument("mmdb"); p.add_argument("csv")
    a=p.parse_args()
    with maxminddb.open_database(a.mmdb) as r, open(a.csv,"w",newline="",encoding="utf-8") as f:
        fields=["network","asn","organization","continent","country","city_geoname_id","city","subdivision1","subdivision2","timezone","city_names","subdivision_names"]
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader()
        for net,rec in r:
            n=ipaddress.ip_network(str(net),strict=False)
            if n.version!=4: continue
            subs=rec.get("subdivisions") or []
            w.writerow({
              "network":str(n),
              "asn":rec.get("autonomous_system_number",""),
              "organization":rec.get("autonomous_system_organization",""),
              "continent":nested(rec,"continent","code") or "",
              "country":nested(rec,"country","iso_code") or nested(rec,"registered_country","iso_code") or "",
              "city_geoname_id":nested(rec,"city","geoname_id") or "",
              "city":nested(rec,"city","names","en") or "",
              "subdivision1":(subs[0].get("iso_code","") if len(subs)>0 else ""),
              "subdivision2":(subs[1].get("iso_code","") if len(subs)>1 else ""),
              "timezone":nested(rec,"location","time_zone") or "",
              "city_names":json.dumps(nested(rec,"city","names") or {},ensure_ascii=False),
              "subdivision_names":json.dumps([v for sub in subs for v in sub.get("names",{}).values()],ensure_ascii=False),
            })
if __name__=="__main__": main()
