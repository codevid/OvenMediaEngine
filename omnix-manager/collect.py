#!/usr/bin/env python3
"""Unprivileged host telemetry collector; no network calls or engine changes."""
import sqlite3,time,shutil,os
from pathlib import Path
DB=Path('/var/lib/omnix-gostream/analytics/metrics.sqlite3')
def counters():
    a=list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
    net={}
    for line in Path('/proc/net/dev').read_text().splitlines()[2:]:
        name,values=line.split(':',1)
        name=name.strip()
        if name=='lo': continue
        v=list(map(int,values.split()))
        net[name]=[v[0],v[8]]
    return sum(a),a[3]+a[4],a[7],net
def collect():
    first=counters()
    t=time.monotonic()
    time.sleep(1)
    second=counters()
    elapsed=time.monotonic()-t
    delta=second[0]-first[0]
    if delta<=0: raise RuntimeError('CPU sample unavailable')
    cpu=max(0,min(100,100*(1-(second[1]-first[1])/delta)))
    steal=max(0,min(100,100*(second[2]-first[2])/delta))
    # Select the default-route interface rather than summing bridge and physical counters.
    iface=None
    for line in Path('/proc/net/route').read_text().splitlines()[1:]:
        f=line.split()
        if len(f)>3 and f[1]=='00000000' and int(f[3],16)&1:
            iface=f[0];break
    rx=tx=None
    if iface in first[3] and iface in second[3]:
        rx,tx=[max(0,b-a)*8/elapsed/1e6 for a,b in zip(first[3][iface],second[3][iface])]
    mem={k:int(v.split()[0]) for k,v in (l.split(':',1) for l in Path('/proc/meminfo').read_text().splitlines()) if v.split() and v.split()[0].isdigit()}
    ram=100*(1-mem['MemAvailable']/mem['MemTotal'])
    disk=shutil.disk_usage('/')
    now=int(time.time())
    with sqlite3.connect(str(DB),timeout=5) as c:
        c.execute('CREATE TABLE IF NOT EXISTS samples (ts INTEGER PRIMARY KEY,cpu REAL,steal REAL,ram REAL,disk REAL,rx REAL,tx REAL,iface TEXT)')
        c.execute('INSERT OR REPLACE INTO samples VALUES (?,?,?,?,?,?,?,?)',(now,cpu,steal,ram,100*disk.used/disk.total,rx,tx,iface))
        c.execute('DELETE FROM samples WHERE ts<?',(now-90*86400,))
if __name__=='__main__': collect()
