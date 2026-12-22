"""Bounded collector-only subprocesses and structural resource diagnostics."""
import os,pathlib,subprocess
def bounded_output(args,*,timeout,text=False):
    if timeout<=0:raise ValueError('INVALID_SUBPROCESS_TIMEOUT')
    env=dict(os.environ);env['GOMAXPROCS']='2'
    result=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,text=text,check=True,env=env)
    return result.stdout
def resource_snapshot():
    try:
        group=next(line.split(':',2)[2]for line in pathlib.Path('/proc/self/cgroup').read_text().splitlines()if line.startswith('0::'))
        root=pathlib.Path('/sys/fs/cgroup')/group.lstrip('/')
        return {n:(root/n).read_text().strip()if(root/n).exists()else None for n in ['pids.current','pids.max','pids.events','memory.current','memory.events']}
    except (OSError,StopIteration):return {'resource_snapshot_available':False}
