#!/usr/bin/env python3
"""Regression checks using hyrax-fakecli only; never uses real subscriptions."""
import argparse,json,os,shutil,sqlite3,subprocess,tempfile
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--only',choices=['all','quota','suppression'],default='all')
p.add_argument('--hyrax',type=Path,required=True);p.add_argument('--fake',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
a=p.parse_args();hyrax=a.hyrax.resolve();fake=a.fake.resolve()
assert 'hyrax-fakecli' in subprocess.check_output([str(fake),'--version'],text=True)

WRAPPER=r'''#!/usr/bin/python3
import sys,os,json,subprocess
from pathlib import Path
real=__REAL__
provider=Path(sys.argv[0]).name
args=sys.argv[1:]
if '--version' in args or '--help' in args:os.execv(real,[real,'--dialect',provider,*args])
prompt=Path(args[args.index('--prompt-file')+1]).read_text() if provider=='grok' and '--prompt-file' in args else (args[args.index('-p')+1] if provider=='grok' else sys.stdin.read(1024*1024))
r=subprocess.run([real,'--dialect',provider,*args],input=prompt,text=True,capture_output=True)
wide=(Path.home()/'.hyrax-review-wide').exists() and 'HYRAX-ROLE: scanner' in prompt
if not wide:
 sys.stdout.write(r.stdout);sys.stderr.write(r.stderr);sys.exit(r.returncode)
def widen(answer):
 for f in answer.get('findings',[]):
  if f.get('file')=='auth.rs':
   f.update(title='new authentication bypass after guard changed',line_start=1,line_end=2,evidence='if true {\n    grant_access();',reasoning='the authentication guard was removed; every caller now reaches grant_access')
 return answer
for line in r.stdout.splitlines():
 event=json.loads(line)
 if isinstance(event.get('structured_output'),dict):event['structured_output']=widen(event['structured_output'])
 if isinstance(event.get('result'),str):
  try:event['result']=json.dumps(widen(json.loads(event['result'])))
  except (ValueError,TypeError):pass
 if event.get('type')=='item.completed' and event.get('item',{}).get('type')=='agent_message':
  event['item']['text']=json.dumps(widen(json.loads(event['item']['text'])))
 print(json.dumps(event))
sys.stderr.write(r.stderr);sys.exit(r.returncode)
'''
class Env:
 def __init__(self,root,wrapper=False,quota=False):
  self.root=root;root.mkdir();root.chmod(0o700);self.home=root/'home';(self.home/'.config/hyrax').mkdir(parents=True);self.bin=root/'bin';self.bin.mkdir();self.repo=root/'repo';self.repo.mkdir()
  self.env=dict(os.environ,HOME=str(self.home),HYRAX_TEST_FIXTURE='1')
  cfg='[limits]\nmin_free_space="1MiB"\nattempt_timeout="60s"\nrun_budget="30m"\ndeadline_reserve="1m"\n'
  if quota:cfg+='workers=1\nmax_log_mib=1\nrun_disk_quota="80MiB"\nworkspace_quota="1GiB"\nretained_quota="2GiB"\n'
  cfg+='[policy]\nhost_readonly=true\n[audit]\nmax_areas=64\nscan_fanout=1\n'
  for name,model in [('claude','claude-review'),('codex','gpt-review'),('grok','grok-review')]:
   dest=self.bin/name
   if wrapper:dest.write_text(WRAPPER.replace('__REAL__',json.dumps(str(fake))));dest.chmod(0o755)
   else:shutil.copy2(fake,dest)
   cfg+=f'[providers.{name}]\nbinary={json.dumps(str(dest))}\nversion="9.9.9-fake"\nmodel="{model}"\n'
   if name=='grok':cfg+='read_tools=["read_file","grep"]\n'
  (self.home/'.config/hyrax/config.toml').write_text(cfg)
  self.git('init','-q','-b','main')
 def git(self,*args):
  return subprocess.check_output(['git','-c','user.name=fixture','-c','user.email=fixture@example.invalid','-c','commit.gpgsign=false',*args],cwd=self.repo,env=self.env,text=True)
 def commit(self):self.git('add','-A');self.git('commit','-qm','fixture')
 def cmd(self,*args):return subprocess.run([str(hyrax),*args],env=self.env,cwd=self.root,text=True,capture_output=True,timeout=180)
 def ready(self):
  d=self.cmd('doctor','--live','--profile','host-readonly','--json');assert d.returncode==0,d.stderr
  trust=self.cmd('trust','--yes','--path',str(self.repo));assert trust.returncode==0,trust.stderr
 def audit(self):return self.cmd('run','--mode','audit','--profile','host-readonly','--path',str(self.repo),'--goal','adversarial synthetic fixture')
 def query(self,sql):
  with sqlite3.connect(self.home/'.hyrax/hyrax.db') as c:return c.execute(sql).fetchall()

def quota(root):
 e=Env(root,quota=True)
 (e.repo/'hyrax.toml').write_text('[snapshot]\nmax_file_bytes=2097152\nmax_total_bytes=67108864\n')
 data=b'x'*(1024*1024)
 for i in range(20):
  directory=e.repo/f'part{i:02}';directory.mkdir()
  for j in range(3):(directory/f'file{j}.rs').write_bytes(data)
 (e.repo/'seed.rs').write_text('go(); // HYRAX-SEEDED-BUG(security,high): seeded check\n')
 e.commit();e.ready();scenario=e.home/'.hyrax-fake';scenario.mkdir(exist_ok=True);(scenario/'scenario').write_text('verbose-json')
 r=e.audit();run=e.home/'.hyrax/runs/RUN-0001';used=sum(f.stat().st_size for f in run.rglob('*') if f.is_file());snapshot=sum(f.stat().st_size for f in (run/'snapshot').rglob('*') if f.is_file())
 result={'audit_exit':r.returncode,'stderr':r.stderr,'run_bytes':used,'snapshot_bytes':snapshot,'run_disk_quota':80*1024*1024,'status':e.query('SELECT status FROM runs'),'attempts':e.query('SELECT count(*) FROM attempts')[0][0],'resource_pressure_events':e.query("SELECT count(*) FROM events WHERE type='resource_pressure'")[0][0],'bug_observed':r.returncode==0 and used>80*1024*1024}
 assert r.returncode == 1 and result['status'] == [('paused',)], result
 assert used < result['run_disk_quota'] and result['resource_pressure_events'] >= 1, result
 return result

def suppression(root):
 e=Env(root,wrapper=True);(e.repo/'auth.rs').write_text('if authenticated(user) {\n    grant_access(); // HYRAX-SEEDED-BUG(security,high): initially approved guarded call\n}\n');e.commit();e.ready();r=e.audit();assert r.returncode==0,r.stderr
 fid=e.query('SELECT id FROM findings WHERE is_merged=1')[0][0];fb=e.root/'feedback.md';fb.write_text(f'F-{fid}: false positive\n');r=e.cmd('feedback','RUN-0001',str(fb));assert r.returncode==0,r.stderr
 (e.repo/'auth.rs').write_text('if true {\n    grant_access(); // HYRAX-SEEDED-BUG(security,high): initially approved guarded call\n}\n');e.commit();(e.home/'.hyrax-review-wide').write_text('wider finding with new root cause')
 r=e.audit();rows=e.query("SELECT title,location_json,suppression_id,class FROM findings WHERE run_id=2 AND is_merged=1");report=(e.home/'.hyrax/runs/RUN-0002/report.md').read_text()
 assert r.returncode == 0 and rows, (r.returncode, r.stderr, rows)
 assert all(sid is None for title,loc,sid,cl in rows), rows
 return {'audit_exit':r.returncode,'stderr':r.stderr,'changed_authentication_guard':True,'findings':rows,'report_mentions_suppressed':'1 suppressed' in report,'bug_observed':any(title=='new authentication bypass after guard changed' and sid is not None for title,loc,sid,cl in rows)}

results={}
with tempfile.TemporaryDirectory(prefix='hyrax-fixed2-critical-') as temporary:
 root=Path(temporary)
 for name,fn in [('run_quota',quota),('suppression_changed_guard',suppression)]:
  if a.only!='all' and (a.only=='quota')!=(name=='run_quota'):continue
  try:results[name]=fn(root/name)
  except Exception as error:results[name]={'setup_error':repr(error)}
  print(name,json.dumps(results[name]),flush=True)
  a.output.write_text(json.dumps(results,indent=2)+'\n')
raise SystemExit(1 if any(v.get('bug_observed') or v.get('setup_error') for v in results.values()) else 0)
