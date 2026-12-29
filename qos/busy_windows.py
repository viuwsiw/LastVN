"""Report consecutive busy windows from qos/tcp_pressure.py without logging addresses."""
import argparse
import csv
from datetime import datetime
import math
from pathlib import Path
import sys


def windows(reader, threshold=100):
    batch = []
    previous = None
    for row in reader:
        # The newest line can be incomplete when copying a live CSV.
        if None in row.values() or not row['TcpExt:TCPTimeouts']:
            break
        now = datetime.fromisoformat(row['utc'])
        if previous is not None and (now-previous).total_seconds() > 7.5:
            if batch:
                yield batch
            batch = []
        previous = now
        if max(float(row['rx_mbps']), float(row['tx_mbps'])) >= threshold:
            batch.append(row)
        elif batch:
            yield batch
            batch = []
    if batch:
        yield batch


def metrics(batch):
    def total(field):
        return sum(int(row[field]) for row in batch)

    def peak(field):
        return max(float(row[field]) for row in batch)

    return dict(first_sample=batch[0]['utc'], last_sample=batch[-1]['utc'],
                samples=len(batch), rx_peak_mbps=peak('rx_mbps'), tx_peak_mbps=peak('tx_mbps'),
                tcp_peak_mib=peak('tcp_sample_peak_mib'),
                available_min_mib=min(int(r['available_mib']) for r in batch),
                pressures=total('TcpExt:TCPMemoryPressures'), receive_drops=total('TcpExt:TCPRcvQDrop'),
                backlog_drops=total('TcpExt:TCPBacklogDrop'), listen_drops=total('TcpExt:ListenDrops'),
                retrans_segments=total('Tcp:RetransSegs'), out_segments=total('Tcp:OutSegs'),
                timeouts=total('TcpExt:TCPTimeouts'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Input sampled at five-second intervals')
    parser.add_argument('csv', type=Path)
    parser.add_argument('--threshold', type=float, default=100)
    parser.add_argument('--since', type=datetime.fromisoformat)
    args = parser.parse_args()
    if not math.isfinite(args.threshold) or args.threshold <= 0:
        parser.error('threshold must be positive')
    if args.since and args.since.tzinfo is None:
        parser.error('--since needs a UTC offset')
    output = None
    with args.csv.open(newline='') as f:
        for batch in windows(csv.DictReader(f), args.threshold):
            if args.since and datetime.fromisoformat(batch[-1]['utc']) < args.since:
                continue
            result = metrics(batch)
            if output is None:
                output = csv.DictWriter(sys.stdout, fieldnames=list(result), lineterminator='\n')
                output.writeheader()
            output.writerow(result)
