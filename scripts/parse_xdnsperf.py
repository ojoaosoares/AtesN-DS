import sys
import re

def parse(text):
    data = {}
    stats_part = text.split("Statistics:")[-1] if "Statistics:" in text else text

    sent_m = re.search(r'Queries sent:\s+([0-9]+)', stats_part)
    comp_m = re.search(r'Queries completed:\s+([0-9]+)', stats_part)
    lost_m = re.search(r'Queries lost:\s+([0-9]+)\s+\(([0-9.]+)%\)', stats_part)
    qps_m = re.search(r'DNS Query Throughput:\s+([0-9.]+)', stats_part)
    mean_m = re.search(r'Average:\s+([0-9.]+)', stats_part)
    p50_m = re.search(r'50th percentile:\s+([0-9.]+)', stats_part)
    p90_m = re.search(r'90th percentile:\s+([0-9.]+)', stats_part)
    p99_m = re.search(r'99th percentile:\s+([0-9.]+)', stats_part)
    p99_9_m = re.search(r'99\.9th percentile:\s+([0-9.]+)', stats_part)

    hw_hits_m = re.search(r'\[HW Hits\] Total:\s+([0-9]+)', stats_part)
    drv_hits_m = re.search(r'\[Driver Hits\] Total:\s+([0-9]+)', stats_part)
    usr_hits_m = re.search(r'\[Userspace Hits\] Total:\s+([0-9]+)', stats_part)
    misses_m = re.search(r'\[Host Misses\] Total:\s+([0-9]+)', stats_part)

    data['sent'] = sent_m.group(1) if sent_m else "0"
    data['comp'] = comp_m.group(1) if comp_m else "0"
    data['lost'] = lost_m.group(1) if lost_m else "0"
    data['loss_pct'] = lost_m.group(2) if lost_m else "0.00"
    data['achieved'] = qps_m.group(1) if qps_m else "0"
    data['mean'] = mean_m.group(1) if mean_m else "0"
    data['p50'] = p50_m.group(1) if p50_m else "0"
    data['p90'] = p90_m.group(1) if p90_m else "0"
    data['p99'] = p99_m.group(1) if p99_m else "0"
    data['p99_9'] = p99_9_m.group(1) if p99_9_m else "0"

    hw_hits = int(hw_hits_m.group(1)) if hw_hits_m else 0
    drv_hits = int(drv_hits_m.group(1)) if drv_hits_m else 0
    usr_hits = int(usr_hits_m.group(1)) if usr_hits_m else 0
    misses = int(misses_m.group(1)) if misses_m else 0
    
    comp_total = int(data['comp'])
    total_queries = (hw_hits + drv_hits + usr_hits) if (hw_hits + drv_hits + usr_hits) > 0 else comp_total
    hit_pct = (hw_hits * 100.0 / total_queries) if total_queries > 0 else 0.0

    data['hw_hits'] = str(hw_hits)
    data['drv_hits'] = str(drv_hits)
    data['usr_hits'] = str(usr_hits)
    data['hw_hit_pct'] = f"{hit_pct:.2f}"
    return data

if __name__ == '__main__':
    content = sys.stdin.read()
    res = parse(content)
    line = "{},{},{},{},{},{},{},{},{},{},{},{},{},{}".format(
        res['sent'], res['comp'], res['lost'], res['loss_pct'],
        res['achieved'], res['mean'], res['p50'], res['p90'],
        res['p99'], res['p99_9'],
        res['hw_hits'], res['drv_hits'], res['usr_hits'], res['hw_hit_pct']
    )
    print(line)
