#!/usr/bin/env python3
import argparse, csv, hashlib, json, os, resource, time
from pathlib import Path

HEADER = ['session_id','device','ip_version','protocol','shape','first_ms','last_ms','packets','bytes','late_evidence','duplicate_batch','out_of_order']

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--sessions', type=int, default=100_000)
    p.add_argument('--devices', type=int, default=20)
    p.add_argument('--seed', type=int, default=20261129)
    p.add_argument('--base-ts', type=int, help='anchor first_ms at this unix-ms instant instead of the fixed 1_700_000_000_000 epoch')
    p.add_argument('--span-ms', type=int, default=86_400_000, help='time span the derived timestamps must stay inside (only with --base-ts)')
    p.add_argument('--with-domains', action='store_true', help='append a domain column so replay emits DNS observations')
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    if a.sessions < 0 or a.devices < 1: p.error('sessions must be >=0 and devices >=1')
    if a.span_ms < 1: p.error('span-ms must be >=1')
    start=time.monotonic(); a.output.parent.mkdir(parents=True,exist_ok=True)
    h=hashlib.sha256(); packets=0; deltas=0
    header=list(HEADER)
    if a.with_domains: header.append('domain')
    with a.output.open('w', newline='') as f:
        w=csv.writer(f, lineterminator='\n'); w.writerow(header)
        for i in range(a.sessions):
            x=(i*1103515245+a.seed*12345)&0x7fffffff
            if a.base_ts is None:
                first_ms=1_700_000_000_000+i*13
                last_ms=first_ms+1000+(x%86400000)
            else:
                first_ms=a.base_ts+(i*13)%a.span_ms
                room=a.base_ts+a.span_ms-first_ms
                last_ms=first_ms+(1000+(x%86400000))%room
            row=[f's{i:08x}',f'device-{i%a.devices:02d}',6 if x%5==0 else 4,
                 [6,17,17,6][x%4],['tcp-long','udp','quic','tls'][x%4],
                 first_ms,last_ms,
                 1+x%128,64+(x%65536),int(i%97==0),int(i%101==0),int(i%89==0)]
            if a.with_domains: row.append(f'd{i%a.devices:02d}.example')
            line=','.join(map(str,row))+'\n'; f.write(line); h.update(line.encode()); packets+=row[7]; deltas+=1
    elapsed=time.monotonic()-start; stat=a.output.stat()
    result={'label':'non-official: macOS arm64, no cgroup limit','seed':a.seed,'devices':a.devices,'sessions':a.sessions,'deltas':deltas,'packets':packets,'buckets':min(a.sessions,900),'dataset_sha256':h.hexdigest(),'dataset_path':str(a.output),'dataset_bytes':stat.st_size,'generation_seconds':elapsed,'generator_cpu_seconds':resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime,'generator_peak_rss_bytes':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*(1 if os.uname().sysname=='Darwin' else 1024),'ingest_latency_ms':None,'query_latency_ms':None,'backlog':None,'cgroup_memory_bytes':None,'process_write_bytes':None}
    if a.base_ts is not None: result['base_ts']=a.base_ts; result['span_ms']=a.span_ms
    if a.with_domains: result['with_domains']=True
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__': main()
