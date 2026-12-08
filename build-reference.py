"""Candidate bundle. --signed-drivers requires actual Microsoft-signed files."""
from pathlib import Path
import argparse,ast,hashlib,json,shutil,subprocess,sys,zipfile,uuid
B=Path(__file__).resolve().parent;ROOT=B.parents[1];P=B/'payload'
parser=argparse.ArgumentParser();group=parser.add_mutually_exclusive_group();group.add_argument('--signed-drivers',type=Path);group.add_argument('--test-pc',action='store_true');parser.add_argument('--output',type=Path);ui_group=parser.add_mutually_exclusive_group();ui_group.add_argument('--ui-asar',type=Path);ui_group.add_argument('--ui-dir',type=Path)
parser.add_argument('--baseline-payload', type=Path, default=ROOT/'work/prototype-installer-20261118/payload')
parser.add_argument('--firewall-daemon', type=Path)
parser.add_argument('--intake-dll', type=Path)
args=parser.parse_args()
channel='internal-preview' if args.signed_drivers else 'internal-test' if args.test_pc else 'isolated-lab'
# Use the install engine as the single release version source.
version=next(ast.literal_eval(n.value) for n in ast.parse((B/'src/setup_engine.py').read_text(encoding='utf-8-sig')).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='VERSION' for t in n.targets))
P=B/('staging-'+version+'-'+uuid.uuid4().hex[:8])
def digest(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def copytree(src,dst):
    shutil.copytree(src,dst,dirs_exist_ok=True,ignore=shutil.ignore_patterns('__pycache__','.venv','*.egg-info','.git','dist','build','*.status.json'))
P.mkdir(exist_ok=True)
baseline=args.baseline_payload
for name in ('python','ui','firewall','bridge'):
    source=args.ui_dir if name=='ui' and args.ui_dir else baseline/name
    if name=='ui' and args.ui_dir:
        for required in ('ransom0-ui.exe','resources/app.asar','resources/app.asar.unpacked'):
            if not (source/required).exists():raise SystemExit('Incomplete matched UI package: '+required)
    copytree(source,P/name)
if args.firewall_daemon:
    shutil.copy2(args.firewall_daemon, P/'firewall/r0-fw-daemon.exe')
if args.ui_asar:
    shutil.copy2(args.ui_asar,P/'ui/resources/app.asar')
    unpacked=Path(str(args.ui_asar)+'.unpacked')
    if not unpacked.is_dir():raise SystemExit('Matching app.asar.unpacked is required')
    target=P/'ui/resources/app.asar.unpacked'
    assert target.resolve().is_relative_to(P.resolve()) and P.resolve().is_relative_to(B.resolve())
    if target.exists():shutil.rmtree(target)
    shutil.copytree(unpacked,target)
from build_intake import build as build_intake
if not args.intake_dll:
    build_intake()
copytree(B/'backend',P/'backend')
if args.intake_dll:
    (P/'backend/native').mkdir(exist_ok=True)
    shutil.copy2(args.intake_dll, P/'backend/native/rg_intake.dll')
(P/'setup').mkdir(exist_ok=True)
for f in (B/'src').glob('*.py'):shutil.copy2(f,P/'setup'/f.name)
(P/'drivers').mkdir(exist_ok=True)
for name,folder in [('Anti_Ransom_Driver','Core'),('Anti_Ransom_FsFilter','Filter')]:
    if args.signed_drivers:
        source=args.signed_drivers/folder
        if not all((source/(name+ext)).is_file() for ext in ('.sys','.inf','.cat')):raise SystemExit('Incomplete signed package: '+folder)
        copytree(source,P/'drivers'/name)
    else:shutil.copy2(B/'drivers'/folder/(name+'.sys'),P/'drivers'/(name+'.sys'))
compiler=r'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
compile_args=[compiler,'/win32icon:'+str(B/'assets/Ransom0.ico'),'/nologo','/target:winexe','/platform:x64','/win32manifest:'+str(B/'src/app.manifest'),
 '/r:System.Windows.Forms.dll','/r:System.Drawing.dll','/r:System.Web.Extensions.dll','/r:System.IO.Compression.dll']
subprocess.run(compile_args+['/out:'+str(P/'RansomGuard.exe'),str(B/'src/Manager.cs')],check=True)
subprocess.run(compile_args+['/out:'+str(P/'Ransom0.exe'),str(B/'src/Dashboard.cs')],check=True)
subprocess.run([compiler,'/nologo','/target:exe','/platform:x64','/r:System.Windows.Forms.dll','/r:System.Web.Extensions.dll',
 '/out:'+str(P/'RansomGuard-Check.exe'),str(B/'src/Readiness.cs')],check=True)
subprocess.run([compiler,'/nologo','/target:exe','/platform:x64','/r:System.Security.dll','/r:System.Web.Extensions.dll',
 '/out:'+str(P/'bridge/RansomGuard.JevBridge.exe'),str(B/'backend/integration/windows/JevBridge.cs')],check=True)
files={str(p.relative_to(P)).replace('\\','/'):digest(p) for p in sorted(P.rglob('*')) if p.is_file() and p.name!='payload-manifest.json' and '__pycache__' not in p.parts}
manifest={'schema':1,'version':version,'channel':channel,'assigned_altitude':False,'distribution':'non-public internal testing only',
 'driver_sha256':{name:digest(P/'drivers'/name/(name+'.sys') if args.signed_drivers else P/'drivers'/(name+'.sys')) for name in ('Anti_Ransom_Driver','Anti_Ransom_FsFilter')},'files':files}
if args.signed_drivers:
    sys.path.insert(0,str(B/'src'))
    from release_policy import check_channel
    from setup_engine import ps
    check_channel(manifest,{}, {'internal_test':True},P,ps)
(P/'payload-manifest.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
zip_path=B/('payload-'+version+'-'+channel+'.zip')
with zipfile.ZipFile(zip_path,'w',zipfile.ZIP_DEFLATED,compresslevel=5) as z:
    for name in list(files)+['payload-manifest.json']:z.write(P/name,name)
out=args.output or ROOT/'outputs/school-demo-20261118';out.mkdir(parents=True,exist_ok=True)
exe=out/('Ransom0_install.exe' if args.test_pc else 'Ransom0_'+('Internal' if args.signed_drivers else 'Lab')+'_install.exe')
subprocess.run(compile_args+['/resource:'+str(zip_path)+',payload.zip','/out:'+str(exe),str(B/'src/Manager.cs')],check=True)
report={'file':str(exe),'bytes':exe.stat().st_size,'sha256':digest(exe),'version':version,'channel':channel,'payload_files':len(files),
 'payload':str(P),'zip':str(zip_path),'ui_asar_sha256':digest(P/'ui/resources/app.asar'),'baseline_ui_unchanged':digest(P/'ui/resources/app.asar')==digest(baseline/'ui/resources/app.asar')}
shutil.copy2(P/'RansomGuard-Check.exe',out/'Ransom0-Check.exe')
(out/('build-test-pc.json' if args.test_pc else 'build.json')).write_text(json.dumps(report,indent=2));print(json.dumps(report))

