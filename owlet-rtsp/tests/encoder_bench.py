"""Run via python - in a disposable, offline Owlet v2.3.6 image."""
import json
import os
import platform
import re
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

os.environ.update(OWLET_OVERLAY="1", OWLET_OVERLAY_VARIANT="C",
                  OWLET_OVERLAY_LABEL="Owlet Crib", OWLET_OVERLAY_PRESET="veryfast")
if __name__ == "__main__" and sys.argv[0] != "-":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.sources import overlay_video_args

cases = [('veryfast', 0), ('veryfast', 2), ('veryfast', 1),
         ('superfast', 2), ('superfast', 1)]
rounds = 3

def run(*args, src=None):
    result = subprocess.run(args, stdin=src or subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=180)
    if result.returncode:
        raise RuntimeError(result.stderr[-1800:])
    return result

def ff(*args, src=None):
    return run('ffmpeg', '-hide_banner', '-nostats', '-y', *args, src=src).stderr

def probe(path):
    data = json.loads(run('ffprobe', '-v', 'error', '-show_entries',
        'packet=stream_index,pts_time,size,data_hash,flags:stream=profile,level,width,height',
        '-show_data_hash', 'sha256', '-of', 'json', path).stdout)
    audio = [(p['pts_time'], p['data_hash']) for p in data['packets'] if p['stream_index']==1]
    video = [p for p in data['packets'] if p['stream_index']==0]
    return data['streams'][0], video, audio

def verify(path, original):
    stream, frames, audio = probe(path)
    pts = [float(p['pts_time']) for p in frames]
    keys = [i for i,p in enumerate(frames) if 'K' in p['flags']]
    if not audio or audio != original[2]:
        raise ValueError('AAC payload or timestamps changed')
    if (stream['profile'],stream['level'],stream['width'],stream['height']) != ('Main',40,1920,1080):
        raise ValueError(str(stream))
    if len(frames)!=len(original[1]) or any(abs(t-float(original[1][0]['pts_time'])-i/15)>0.00003 for i,t in enumerate(pts)):
        raise ValueError('Frame count or cadence changed')
    if keys != list(range(0,len(frames),15)):
        raise ValueError(f'Unexpected keyframes {keys}')
    trace = ff('-i',path,'-an','-c:v','copy','-bsf:v','trace_headers','-f','null','-')
    if trace.count('first_mb_in_slice')!=len(frames):
        raise ValueError('Unexpected slice count')
    return sum(int(p['size']) for p in frames)*8/1000/(len(frames)/15)

def quality(source, path):
    # Exclude the changing wall clock from both pictures.
    graph = ('[0:v]crop=1920:952:0:128,setpts=PTS-STARTPTS[r];'
             '[1:v]crop=1920:952:0:128,setpts=PTS-STARTPTS[t];[r][t]ssim=shortest=1')
    log = ff('-threads','1','-i',source,'-threads','1','-i',path,
             '-filter_complex_threads','1','-filter_complex',graph,'-an','-f','null','-')
    return float(re.search(r'All:([0-9.]+)',log)[1])

def bench(root, rate):
    source, path = root/'source.nut', root/'output.nut'
    ff('-f','lavfi','-i',f'testsrc2=size=1920x1080:rate={rate}:duration=6',
       '-f','lavfi','-i','anullsrc=r=16000:cl=mono:d=6','-vf','fps=15',
       '-c:v','libx264','-preset','ultrafast','-threads:v','2','-tune','zerolatency',
       '-c:a','aac','-output_ts_offset','1766000000','-f','nut',source)
    original = probe(source)
    duration = len(original[1])/15
    table = {case:[] for case in cases}
    for r in range(rounds):
        print('Round',r+1,flush=True)
        start = 2*r
        for preset,n in cases[start:]+cases[:start]:
            os.environ['OWLET_OVERLAY_PRESET'] = preset
            os.environ['OWLET_OVERLAY_THREADS'] = str(n or "auto")
            args = overlay_video_args()
            if args.count("-threads:v") != 1 or args[args.index("-threads:v")+1] != str(n):
                raise RuntimeError("Unexpected encoder thread selection")
            with source.open('rb') as handle:
                log = ff('-benchmark','-copyts','-probesize','262144','-analyzeduration','500000',
                         '-threads','1','-f','nut','-i','pipe:0','-map','0:v:0','-map','0:a?',
                         *args,'-c:a','copy','-f','nut',path,src=handle)
            user,sys,wall = map(float,re.search(r'utime=([.0-9]+)s stime=([.0-9]+)s rtime=([.0-9]+)s',log).groups())
            rss = int(re.search(r'maxrss=(\d+)',log)[1])/1024
            kbps = verify(path, original)
            score = quality(source,path)
            table[preset,n].append(((user+sys)*100/duration,rss,duration/wall,kbps,score))
    print('preset    threads CPU%  RSS_MiB speed  kbps  SSIM   (medians)')
    for (preset,n),rows in table.items():
        cpu,rss,speed,kbps,score = map(statistics.median,zip(*rows))
        print(f"{preset:10} {str(n or 'auto'):>4} {cpu:6.1f} {rss:7.1f} {speed:5.2f}x {kbps:5.0f} {score:.5f}",flush=True)

if __name__ == "__main__":
    print(platform.machine(),run('ffmpeg','-version').stdout.splitlines()[0],flush=True)
    print('Variant C, 1080p15. CPU% = CPU seconds per 100 seconds of video.',flush=True)
    with tempfile.TemporaryDirectory() as folder:
        for rate in (1,15):
            print('Synthetic scene changes per second',rate,flush=True)
            bench(Path(folder),rate)
    print('PASS - Main L4, frame count, cadence, GOP, slice count and AAC copy')
