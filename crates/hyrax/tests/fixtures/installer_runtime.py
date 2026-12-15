#!/usr/bin/env python3
"""Isolated installer review. curl is stubbed; HOME and every mutation are temporary."""
import argparse
import fcntl
import hashlib
import io
import json
import os
import platform
from pathlib import Path
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--source', type=Path, required=True)
p.add_argument('--hyrax', type=Path, required=True)
p.add_argument('--output', type=Path, required=True)
a = p.parse_args()
source = a.source.resolve()
binary = a.hyrax.resolve()
installer = source / 'scripts/install.sh'

OLD = b'#!/bin/sh\nprintf "old healthy binary\\n"\n'
GOOD = b'#!/bin/sh\nprintf "hyrax 0.1.0\\n"\n'
BAD = b'#!/bin/sh\nexit 42\n'
CURL = '''#!/usr/bin/python3
import os,sys
from pathlib import Path
args=sys.argv[1:]
data=Path(os.environ['PROBE_SUM'] if args[-1].endswith('.sha256') else os.environ['PROBE_ASSET']).read_bytes()
if '-o' in args: Path(args[args.index('-o')+1]).write_bytes(data)
else: sys.stdout.buffer.write(data)
'''

def archive(path, payload):
    with tarfile.open(path, 'w:xz' if platform.system()=='Darwin' else 'w:gz') as tar:
        info = tarfile.TarInfo('hyrax')
        info.mode = 0o755
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))

OPTIONAL = ['setsid', 'perl', 'ps']

def prepare(root, payload, with_hasher=True, wrong_sum=False, drop=()):
    root.mkdir(mode=0o700)
    home = root / 'home'
    home.mkdir(mode=0o700)
    tools = root / 'tools'
    tools.mkdir()
    names = ['uname', 'mkdir', 'mktemp', 'mkfifo', 'tee', 'tar', 'cut', 'cat', 'install', 'mv', 'rm', 'gzip', 'sleep', 'wc']
    if with_hasher: names += ['shasum' if shutil.which('shasum') else 'sha256sum']
    names += [n for n in OPTIONAL if n not in drop and shutil.which(n)]
    for name in names:
        resolved = shutil.which(name)
        assert resolved, name
        (tools/name).symlink_to(resolved)
    curl = tools/'curl'
    curl.write_text(CURL)
    curl.chmod(0o755)
    package = root/'asset.tar.gz'
    archive(package, payload)
    checksum = root/'asset.sha256'
    digest = '0'*64 if wrong_sum else hashlib.sha256(package.read_bytes()).hexdigest()
    checksum.write_text(digest+'  fixture.tar.gz\n')
    install = home/'.local/bin'
    install.mkdir(parents=True)
    program = install/'hyrax'
    program.write_bytes(OLD)
    program.chmod(0o755)
    env = dict(os.environ, HOME=str(home), PATH=str(tools), HYRAX_REPO='fixture/hyrax',
               HYRAX_INSTALL_DIR=str(install), HYRAX_VERSION='v0.1.0', HYRAX_NO_PROGRESS='1',
               PROBE_SUM=str(checksum), PROBE_ASSET=str(package), TMPDIR=str(root))
    return home, program, env

HANG = b'#!/bin/sh\necho $$ > "$HOME/hang-self"\nsleep 1000 &\necho $! > "$HOME/hang-child"\nwait\n'
LEAVES_CHILD = b'#!/bin/sh\nsleep 1000 </dev/null >/dev/null 2>&1 &\necho $! > "$HOME/hang-child"\nprintf "hyrax 0.1.0\\n"\n'
FLOOD = b'''#!/usr/bin/python3
import os, signal
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
n = 0
try:
    n += os.write(1, b'hyrax 0.1.0\\n')
    for _ in range(128):
        n += os.write(1, b'x' * 65536)
except OSError:
    pass
with open(os.path.join(os.environ['HOME'], 'flood-written'), 'w') as f:
    f.write(str(n))
'''

def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    state = subprocess.run(['/bin/ps', '-o', 'stat=', '-p', str(pid)], capture_output=True, text=True).stdout.strip()
    return bool(state) and not state.startswith('Z')

def install_case(root, payload, with_hasher=True, wrong_sum=False, timeout=4, shell='/bin/sh',
                 drop=(), term_when_started=False):
    home, program, env = prepare(root, payload, with_hasher, wrong_sum, drop)
    child = subprocess.Popen([shell, str(installer)], env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, start_new_session=True)
    timed_out = False
    started = time.monotonic()
    if term_when_started:
        until = time.monotonic() + 8
        while not (home/'hang-child').exists() and child.poll() is None and time.monotonic() < until:
            time.sleep(.02)
        assert (home/'hang-child').exists(), 'candidate did not start'
        child.send_signal(signal.SIGTERM)
    try:
        out, err = child.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        if child.poll() is None:
            assert os.getpgid(child.pid) == child.pid
            os.killpg(child.pid, signal.SIGKILL)
        out, err = child.communicate(timeout=3)
    result = dict(exit=child.returncode, timed_out=timed_out,
                  elapsed_seconds=round(time.monotonic()-started,3), stdout=out, stderr=err,
                  old_binary_preserved=program.exists() and program.read_bytes()==OLD,
                  candidate_installed=program.exists() and program.read_bytes()==payload)
    result['shell'] = shell
    result['candidate_started'] = (home/'hang-child').exists()
    time.sleep(0.3)
    for name, key in [('hang-child', 'candidate_child_alive'), ('hang-self', 'candidate_alive')]:
        marker = home/name
        if marker.exists():
            pid = int(marker.read_text())
            result[key] = alive(pid)
            if result[key]:
                os.kill(pid, signal.SIGKILL)
    written = home/'flood-written'
    if written.exists():
        result['flood_bytes_written'] = int(written.read_text())
    return result

def purge_live_owner(root, renamed=False):
    home, program, env = prepare(root, GOOD)
    shutil.copy2(binary, program)
    if renamed:
        alternate = program.with_name('hyrax-alt')
        shutil.copy2(program, alternate)
        program = alternate
        env['PATH'] = '/usr/bin:/bin'
    config = home/'.config/hyrax'
    config.mkdir(parents=True)
    ready, stop = root/'worker-ready', root/'stop-worker'
    worker = root/'version-worker.py'
    worker.write_text('''#!/usr/bin/python3
import sys,time,os
from pathlib import Path
ready=Path(%s); stop=Path(%s)
if '--version' in sys.argv:
 ready.write_text(str(os.getpid()))
 for _ in range(160):
  if stop.exists(): break
  time.sleep(.05)
 print('9.9.9-fake')
else: print('synthetic help')
''' % (repr(str(ready)), repr(str(stop))))
    worker.chmod(0o755)
    text = '[policy]\nhost_readonly=true\n[limits]\nmin_free_space="1MiB"\n'
    for name in ['claude','codex','grok']:
        text += f'[providers.{name}]\nbinary={json.dumps(str(worker))}\nversion="9.9.9-fake"\nmodel="{name}-review"\n'
    (config/'config.toml').write_text(text)
    run_env = dict(os.environ, HOME=str(home), PATH='/usr/bin:/bin')
    owner = subprocess.Popen([str(program),'doctor','--profile','host-readonly'], env=run_env,
                             stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        until = time.monotonic()+8
        while not ready.exists() and owner.poll() is None and time.monotonic()<until:
            time.sleep(.02)
        assert ready.exists() and owner.poll() is None, 'synthetic version worker not reached'
        state = home/'.hyrax'
        lock = state/'owner.lock'
        assert lock.exists()
        with lock.open('rb') as handle:
            try:
                fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
                held = False
                fcntl.flock(handle,fcntl.LOCK_UN)
            except BlockingIOError:
                held = True
        assert held, 'native Hyrax owner did not hold the lock'
        result = subprocess.run(['/bin/sh',str(installer),'--purge'],env=env,
                                text=True,capture_output=True,timeout=5)
        return dict(purge_exit=result.returncode, owner_lock_held_before=True,
                    renamed_owner=renamed,
                    owner_alive_after=owner.poll() is None, state_exists_after=state.exists(),
                    config_exists_after=config.exists(), stdout=result.stdout,stderr=result.stderr,
                    installed_binary_preserved=(home/'.local/bin/hyrax').exists(),
                    bug_observed=result.returncode==0 and not state.exists())
    finally:
        stop.write_text('stop')
        try:
            owner.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            owner.kill()
            owner.communicate(timeout=5)
        time.sleep(.2)

def removable_data(root, mode='complete'):
    home, program, env = prepare(root, GOOD)
    shutil.copy2(binary, program)
    state=home/'.hyrax';state.mkdir(mode=0o700)
    config=home/'.config/hyrax';config.mkdir(parents=True)
    (config/'settings').write_text('retain or erase by protocol')
    outside=root/'keep.txt';outside.write_text('outside')
    (state/'alias').symlink_to(outside)
    marker=None
    if mode=='quarantine':
        marker=state/'doctor-quarantine.json';marker.write_text('preserve evidence')
    elif mode=='incomplete':
        marker=state/('a'*32+'-request.json');marker.write_text('{}')
    elif mode=='config-alias':
        shutil.rmtree(config);config.symlink_to(root,target_is_directory=True)
    elif mode=='missing-binary':
        program.unlink()
    result=subprocess.run(['/bin/sh',str(installer),'--purge'],env=env,text=True,capture_output=True,timeout=10)
    return dict(exit=result.returncode,stdout=result.stdout,stderr=result.stderr,
                binary_exists=program.exists(),state_entries=sorted(x.name for x in state.iterdir()),
                config_exists=config.exists(),outside_preserved=outside.read_text()=='outside',
                marker_preserved=marker is None or marker.exists())

def completed_doctor_purge(root):
    home, program, env=prepare(root,GOOD)
    shutil.copy2(binary,program)
    config=home/'.config/hyrax';config.mkdir(parents=True)
    worker=root/'version.py'
    worker.write_text("#!/usr/bin/python3\nimport sys\nprint('9.9.9-fake' if '--version' in sys.argv else 'synthetic help')\n")
    worker.chmod(0o755)
    text='[policy]\nhost_readonly=true\n[limits]\nmin_free_space="1MiB"\n'
    for name in ['claude','codex','grok']:
        text+=f'[providers.{name}]\nbinary={json.dumps(str(worker))}\nversion="9.9.9-fake"\nmodel="{name}-fixture"\n'
    (config/'config.toml').write_text(text)
    run_env=dict(os.environ,HOME=str(home),PATH='/usr/bin:/bin')
    doctor=subprocess.run([str(program),'doctor','--profile','host-readonly'],env=run_env,text=True,capture_output=True,timeout=30)
    assert doctor.returncode==3,(doctor.returncode,doctor.stderr)
    state=home/'.hyrax';lock=state/'owner.lock';inode=lock.stat().st_ino
    result=subprocess.run(['/bin/sh',str(installer),'--purge'],env=env,text=True,capture_output=True,timeout=15)
    return dict(exit=result.returncode,stderr=result.stderr,binary_removed=not program.exists(),
                config_removed=not config.exists(),remaining=sorted(x.name for x in state.iterdir()),
                same_lock_inode=lock.exists() and lock.stat().st_ino==inode)

def broken_backend(root):
    home,program,env=prepare(root,GOOD)
    name='shasum' if (root/'tools/shasum').exists() else 'sha256sum'
    tool=root/'tools'/name;tool.unlink();tool.write_text('#!/bin/sh\nexit 23\n');tool.chmod(0o755)
    result=subprocess.run(['/bin/sh',str(installer)],env=env,text=True,capture_output=True,timeout=5)
    return dict(exit=result.returncode,stderr=result.stderr,old_binary_preserved=program.read_bytes()==OLD)

SHELLS=[]
for candidate in ['/bin/sh','/bin/bash','/bin/dash','/usr/bin/dash']:
    if os.path.exists(candidate) and os.path.realpath(candidate) not in [os.path.realpath(s) for s in SHELLS]:
        SHELLS.append(candidate)
BASH=next((s for s in ['/bin/bash','/usr/bin/bash'] if os.path.exists(s)),None)
DASH=next((s for s in ['/bin/dash','/usr/bin/dash'] if os.path.exists(s)),None)

results={}
with tempfile.TemporaryDirectory(prefix='hyrax-installer-regression-') as temp:
    root=Path(temp)
    leak_cases=[]
    for index,shell in enumerate(SHELLS):
        tag=Path(shell).name+str(index)
        leak_cases+=[
            (f'hanging_candidate_{tag}',lambda shell=shell,tag=tag:install_case(root/f'hang-{tag}',HANG,timeout=25,shell=shell)),
            (f'term_during_check_{tag}',lambda shell=shell,tag=tag:install_case(root/f'term-{tag}',HANG,timeout=10,shell=shell,term_when_started=True)),
            (f'success_leaves_child_{tag}',lambda shell=shell,tag=tag:install_case(root/f'leave-{tag}',LEAVES_CHILD,timeout=10,shell=shell)),
            (f'oversized_output_{tag}',lambda shell=shell,tag=tag:install_case(root/f'flood-{tag}',FLOOD,timeout=10,shell=shell)),
        ]
    if shutil.which('perl'):
        leak_cases.append(('isolation_via_perl',lambda:install_case(root/'perl',LEAVES_CHILD,timeout=10,drop=('setsid',))))
    if BASH:
        leak_cases.append(('isolation_via_job_control',lambda:install_case(root/'jobs',LEAVES_CHILD,timeout=10,shell=BASH,drop=('setsid','perl'))))
    if DASH:
        leak_cases.append(('no_isolation_refused',lambda:install_case(root/'refused',LEAVES_CHILD,timeout=10,shell=DASH,drop=('setsid','perl'))))
    cases=leak_cases+[
        ('valid_install',lambda:install_case(root/'valid',GOOD)),
        ('bad_checksum',lambda:install_case(root/'checksum',GOOD,wrong_sum=True)),
        ('invalid_binary_update',lambda:install_case(root/'invalid',BAD)),
        ('wrong_version_update',lambda:install_case(root/'wrong-version',b'#!/bin/sh\nprintf "hyrax 99.0.0\\n"\n')),
        ('missing_hasher',lambda:install_case(root/'no-hasher',GOOD,with_hasher=False)),
        ('failed_hasher',lambda:broken_backend(root/'failed-hasher')),
        ('purge_live_owner',lambda:purge_live_owner(root/'purge')),
        ('purge_renamed_live_owner',lambda:purge_live_owner(root/'purge-renamed',renamed=True)),
        ('purge_quiescent',lambda:removable_data(root/'quiescent')),
        ('purge_after_doctor',lambda:completed_doctor_purge(root/'doctor-completed')),
        ('purge_quarantine',lambda:removable_data(root/'quarantine','quarantine')),
        ('purge_incomplete',lambda:removable_data(root/'incomplete','incomplete')),
        ('purge_config_alias',lambda:removable_data(root/'config-alias','config-alias')),
        ('purge_missing_binary',lambda:removable_data(root/'missing-binary','missing-binary')),
    ]
    for name,fn in cases:
        results[name]=fn()
        print(name,json.dumps(results[name]),flush=True)
        a.output.write_text(json.dumps(results,indent=2)+'\n')
    assert results['valid_install']['exit']==0 and results['valid_install']['candidate_installed']
    for name,r in results.items():
        if name.startswith('hanging_candidate_'):
            assert r['exit']!=0 and not r['timed_out'] and r['old_binary_preserved'],r
            assert 'within 10 s' in r['stderr'] and r['candidate_alive'] is False and r['candidate_child_alive'] is False,r
        elif name.startswith('term_during_check_'):
            assert r['exit']==143 and not r['timed_out'] and r['old_binary_preserved'],r
            assert r['candidate_alive'] is False and r['candidate_child_alive'] is False,r
        elif name.startswith('success_leaves_child_') or name in ('isolation_via_perl','isolation_via_job_control'):
            assert r['exit']==0 and r['candidate_installed'] and r['candidate_child_alive'] is False,r
        elif name.startswith('oversized_output_'):
            assert r['exit']!=0 and 'oversized' in r['stderr'] and r['old_binary_preserved'],r
            assert r['flood_bytes_written']<=9216,r
    if 'no_isolation_refused' in results:
        r=results['no_isolation_refused']
        assert r['exit']!=0 and 'own process group' in r['stderr'] and r['old_binary_preserved'] and not r['candidate_started'],r
    for name in ['bad_checksum','invalid_binary_update','wrong_version_update','missing_hasher']:
        assert results[name]['exit']!=0 and not results[name]['timed_out'] and results[name]['old_binary_preserved'],results[name]
    assert results['failed_hasher']['exit']!=0 and results['failed_hasher']['old_binary_preserved']
    for name in ['purge_live_owner','purge_renamed_live_owner']:
        r=results[name]
        assert r['purge_exit']==5 and r['owner_alive_after'] and r['state_exists_after'] and r['config_exists_after'] and r['installed_binary_preserved'],r
    r=results['purge_quiescent']
    assert r['exit']==0 and not r['binary_exists'] and not r['config_exists'] and r['state_entries']==['owner.lock'] and r['outside_preserved'],r
    r=results['purge_after_doctor']
    assert r['exit']==0 and r['binary_removed'] and r['config_removed'] and r['remaining']==['owner.lock'] and r['same_lock_inode'],r
    for name in ['purge_quarantine','purge_incomplete','purge_config_alias','purge_missing_binary']:
        r=results[name]
        assert r['exit']!=0 and r['config_exists'] and r['outside_preserved'] and r['marker_preserved'],r
    assert results['purge_quarantine']['exit']==3 and results['purge_incomplete']['exit']==3
print('all installer safety requirements passed',flush=True)
