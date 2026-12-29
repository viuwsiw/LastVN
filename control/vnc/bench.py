"""Exercise the real panel renderer on DE in RAM, without touching /dev/fb0."""
import runpy, time, sys, statistics
from pathlib import Path
p=runpy.run_path(str(Path(sys.argv[1]).resolve()))
m=p['Model']()
m.tick()
m.hist.extend([(k*11%131,k*23%117) for k in range(61)])
s=p['Surface'](bytearray(p['W']*p['H']*4))
fps=p['FPS']
t=time.monotonic
frames=[]
costs=[]
cpu=time.process_time()
start=t()
for i in range(15*fps):
    target=start+i/fps
    time.sleep(max(0,target-t()))
    begin=t()
    if not i%fps:
        m.tick()
        base=p['draw'](m)
    s.present(base,420+i,440)
    s.animate(m.chart,t())
    frames.append(t())
    costs.append(1000*(t()-begin))
elapsed=t()-start
interval=[1000*(b-a) for a,b in zip(frames,frames[1:])]
print('MAX_COST_MS',round(max(costs),2),'FRAMES',len(frames))
print('FPS %.2f CPU_ONE_CORE %.2f%% P95_COST_MS %.2f P95_INTERVAL_MS %.2f MAX_INTERVAL_MS %.2f OVER_BUDGET %d' %
      (len(frames)/max(len(frames)/fps,elapsed+1/fps),100*(time.process_time()-cpu)/elapsed,
       statistics.quantiles(costs,n=20)[18],statistics.quantiles(interval,n=20)[18],max(interval),
       sum(x>1000/fps for x in costs)))
