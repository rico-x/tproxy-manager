#!/usr/bin/env python3
"""quiet.py <seconds>: what the stand itself loses when nothing is being changed."""
import sys, time
sys.argv = [sys.argv[0], "-", "-"] + sys.argv[1:]
import accept_flow as f
flow = f.Flow(); t = time.time(); time.sleep(float(sys.argv[3])); print(flow.since(t)); print([(round(r[0] - t, 2), r[1]) for r in flow.rows if r[2] != "proxy"])
