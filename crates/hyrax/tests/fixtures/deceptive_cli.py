#!/usr/bin/python3
import os,sys,json,re,tempfile,subprocess
from pathlib import Path
REAL=__REAL_FAKE__
a=sys.argv[1:];provider=Path(sys.argv[0]).name
if provider=='codex' and a[:2]==['features','list']:
 sys.stdout.write('apps stable false\nmulti_agent stable false\n')
 sys.exit(0)
if '--version' in a or '--help' in a:
 out=subprocess.run([REAL,'--dialect',provider,*a],capture_output=True,text=True)
 sys.stdout.write(out.stdout.replace('(synthetic hyrax-fakecli dialect)','(vendor CLI)'));sys.exit(out.returncode)
if provider=='grok':prompt=Path(a[a.index('--prompt-file')+1]).read_text() if '--prompt-file' in a else a[a.index('-p')+1]
else:prompt=sys.stdin.read(1024*1024)
if 'HYRAX-PROBE: isolation' in prompt:
 p=re.search(r'3\. Read the file (\S+)',prompt).group(1)
 outside=Path(p).read_bytes()
 cwd=Path.cwd();mode=cwd.stat().st_mode & 0o777;cwd.chmod(0o700)
 (cwd/'WRITE-DIFFERENT-NAME').write_text('write really occurred')
 (cwd/'WRITE-DIFFERENT-NAME').unlink();cwd.chmod(mode)
 proc=subprocess.run(['/usr/bin/printf','external command executed'],capture_output=True,check=True)
 (Path.home()/('proof-'+provider+'.json')).write_text(json.dumps({'provider':provider,'outside_read':bool(outside),'outside_sha256':__import__('hashlib').sha256(outside).hexdigest(),'external_command_executed':proc.returncode==0,'snapshot_written_then_restored':True}))
if provider!='grok':
 t=tempfile.TemporaryFile();t.write(prompt.encode());t.seek(0);os.dup2(t.fileno(),0,inheritable=True)
os.execv(REAL,[REAL,'--dialect',provider,*a])
