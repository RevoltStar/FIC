#!/usr/bin/python3
"""Dedicated VM GUI input fixture. No prototype PAM hooks or context synthesis."""
import base64, fcntl, hashlib, hmac, json, os, pwd, secrets, struct, subprocess, sys, time
from pathlib import Path
assert os.geteuid()==0
assert subprocess.run(['systemd-detect-virt','--vm'],capture_output=True).returncode==0
B=Path('/root/fic-g2e-baseline')
assert (B/'baseline.json').exists() and not (B/'emergency-restored').exists()
USER='ficg2e'
STORE=B/'fixture.json'
OUT=Path('/home/admsys/fic-g2e/gui-evidence');OUT.mkdir(exist_ok=True)
def uid(): return pwd.getpwnam(USER).pw_uid

def run(*args,**kw): return subprocess.run(args,check=True,**kw)

def write(path,text,mode=0o600):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,mode)
 os.fchmod(fd,mode)
 with os.fdopen(fd,'w') as f:f.write(text)

def input_keys(keys):
    fd = os.open('/dev/uinput', os.O_WRONLY | os.O_NONBLOCK)
    try:
        fcntl.ioctl(fd, 0x40045564, 1)  # UI_SET_EVBIT EV_KEY
        for key in range(1, 256):
            fcntl.ioctl(fd, 0x40045565, key)
        os.write(fd, struct.pack('80sHHHHI', b'FIC disposable GUI fixture', 3, 1, 1, 1, 0) + bytes(1024))
        fcntl.ioctl(fd, 0x5501)  # UI_DEV_CREATE
        time.sleep(1)
        def emit(key, value):
            os.write(fd, struct.pack('llHHi', 0, 0, 1, key, value))
            os.write(fd, struct.pack('llHHi', 0, 0, 0, 0, 0))
        for key in keys:
            emit(key, 1)
            time.sleep(.025)
            emit(key, 0)
            time.sleep(.025)
        time.sleep(.25)
    finally:
        fcntl.ioctl(fd, 0x5502)
        os.close(fd)

def type_text(text):
    mapping = dict(zip('1234567890', range(2, 12)))
    mapping.update(zip('qwertyuiop', range(16, 26)))
    mapping.update(zip('asdfghjkl', range(30, 39)))
    mapping.update(zip('zxcvbnm', range(44, 51)))
    input_keys([mapping[c] for c in text])

def x11_environment():
    import shlex
    display=':0'
    for row in subprocess.check_output(['loginctl','list-sessions','--no-legend'],text=True).splitlines():
        a=row.split()
        if len(a)>3 and a[1]==str(uid()) and a[3]=='seat0':
            active=subprocess.check_output(['loginctl','show-session',a[0],'-p','Active','--value'],text=True).strip()
            if active=='yes':
                value=subprocess.check_output(['loginctl','show-session',a[0],'-p','Display','--value'],text=True).strip()
                if value:display=value
    lines=subprocess.check_output(['ps','-C','Xorg','-o','pid=,args='],text=True).splitlines()
    processes=[(int(line.split(None,1)[0]),shlex.split(line.split(None,1)[1])) for line in lines]
    choices=[args for _,args in processes]
    matching=[a for a in choices if display in a]
    if not matching:matching=[a for a in choices if any(v.startswith(f'/run/user/{uid()}/') for v in a)]
    if not matching and display==':0':matching=[a for a in choices if '-displayfd' in a]
    assert len(matching)==1,'active subject Xorg authority ambiguous'
    args=matching[0]
    pid=next(pid for pid,value in processes if value==args)
    # GDM registers logind before allocating the user Xorg display; its Display
    # property can be empty. Locate the chosen Xorg's actual kernel socket. This
    # is only GUI transport selection, never an MFA/session identity predicate.
    sockets=set()
    for fd in Path('/proc').joinpath(str(pid),'fd').iterdir():
     try:sockets.add(os.readlink(fd))
     except FileNotFoundError:pass
    displays=set()
    import re
    for row in Path('/proc/net/unix').read_text().splitlines()[1:]:
     a=row.split()
     if len(a)==8 and 'socket:['+a[6]+']' in sockets:
      match=re.fullmatch(r'@?/tmp/.X11-unix/X([0-9]+)',a[7])
      if match:displays.add(':'+match[1])
    assert len(displays)==1,'native Xorg socket mapping ambiguous'
    os.environ['XAUTHORITY']=args[args.index('-auth')+1]
    os.environ['DISPLAY']=displays.pop()

def otp_value(fixture):
    msg = struct.pack('>Q', int(time.time()) // 30)
    digest = hmac.new(base64.b32decode(fixture['seed']), msg, hashlib.sha1).digest()
    return (struct.unpack('>I', digest[digest[-1] & 15:(digest[-1] & 15) + 4])[0] & 0x7fffffff) % 1000000

def active():
 matches=[]
 for row in subprocess.check_output(['loginctl','list-sessions','--no-legend'],text=True).splitlines():
  a=row.split()
  if len(a)>3 and a[1]==str(uid()) and a[3]=='seat0':
   props=subprocess.check_output(['loginctl','show-session',a[0],'-p','Type','-p','Active'],text=True)
   if 'Active=yes' in props and 'Type=x11' in props:matches.append(a[0])
 assert len(matches)==1,'unique active native X11 subject not proven'
 return matches[0]

def screen(label):
 from PIL import ImageGrab
 x11_environment()
 target=OUT/(label+'.png')
 ImageGrab.grab(xdisplay=os.environ['DISPLAY']).save(target)
 os.chmod(target,0o644)
 text=subprocess.check_output(['tesseract',str(target),'stdout','-l','eng','--psm','6'],stderr=subprocess.DEVNULL,text=True,env={**os.environ,'OMP_THREAD_LIMIT':'1'})
 print(text.strip(),flush=True)
 return text.lower()

def call(method):
 desktop=(B/'desktop').read_text()
 bus,path=(('org.xfce.ScreenSaver','/org/xfce/ScreenSaver') if desktop=='xfce' else
           ('org.gnome.ScreenSaver','/org/gnome/ScreenSaver') if desktop=='gnome-xorg' else
           ('org.freedesktop.ScreenSaver','/ScreenSaver'))
 return subprocess.check_output(['runuser','-u',USER,'--','env',f'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid()}/bus','gdbus','call','--session','--dest',bus,'--object-path',path,'--method',bus+'.'+method],text=True).strip()

def locked():
 val=call('GetActive');assert val in ('(true,)','(false,)');return val=='(true,)'

def main():
 cmd=sys.argv[1]
 if cmd=='setup':
  assert not STORE.exists() and USER not in json.loads((B/'baseline.json').read_text())['users']
  try:pwd.getpwnam(USER)
  except KeyError:pass
  else:raise AssertionError('preexisting account')
  fixture=dict(password=secrets.token_hex(12)+'246810',seed=base64.b32encode(secrets.token_bytes(20)).decode())
  write(STORE,json.dumps(fixture))
  run('useradd','-m','-s','/bin/bash',USER)
  run('chpasswd',input=USER+':'+fixture['password']+'\n',text=True)
  path=Path('/etc/security/fic-mfa');path.mkdir(mode=0o700,exist_ok=True);assert path.stat().st_mode&0o777==0o700
  write(path/('totp-'+USER),fixture['seed']+'\n" TOTP_AUTH\n')
  print('VM fixture ready; secrets retained root-only')
 elif cmd=='session':
  desktop=sys.argv[2];assert desktop in ('plasmax11','xfce')
  for dm in ('gdm','sddm','lightdm'):subprocess.run(['systemctl','stop',dm],capture_output=True)
  subprocess.run(['loginctl','terminate-user',USER],capture_output=True)
  time.sleep(2)
  account=Path('/var/lib/AccountsService/users')/USER
  write(account,'[User]\nSession='+desktop+'\nXSession='+desktop+'\nSystemAccount=false\n')
  # Save the preexisting SDDM selector separately; it is outside the PAM baseline.
  state=Path('/var/lib/sddm/state.conf');backup=B/'sddm-state.original'
  if not (B/'sddm-state.captured').exists():
   if state.exists():backup.write_bytes(state.read_bytes())
   (B/'sddm-state.captured').touch()
  write(state,'[Last]\nSession=/usr/share/xsessions/'+desktop+'.desktop\nUser='+USER+'\n',0o644)
  write(B/'desktop',desktop)
  run('systemctl','start','sddm');time.sleep(5)
  screen('greeter-'+desktop)
 elif cmd=='login':
  deadline=time.monotonic()+15
  while True:
   text=screen('greeter-guard')
   if USER in text and 'admsys' not in text:break
   assert time.monotonic()<deadline,'greeter subject not proven';time.sleep(1)
  fixture=json.loads(STORE.read_text())
  type_text(fixture['password']+f'{otp_value(fixture):06}');input_keys([28])
  deadline=time.monotonic()+40
  while True:
   try:sid=active();break
   except AssertionError:assert time.monotonic()<deadline,'native login failed';time.sleep(.5)
  print('native active X11 session='+sid)
 elif cmd=='screen': screen(sys.argv[2])
 elif cmd=='lock':
  active()
  if not locked():call('Lock')
  time.sleep(2);assert locked();input_keys([42]);time.sleep(.5);screen('locked')
 elif cmd=='clear':
  active();assert locked();x11_environment();run('xdotool','key','ctrl+a','BackSpace')
 elif cmd=='key':input_keys([{'enter':28,'esc':1,'tab':15,'shift':42}[sys.argv[2]]])
 elif cmd=='type':
  active();assert locked(),'refuse credentials in unlocked desktop'
  fixture=json.loads(STORE.read_text());kind=sys.argv[2]
  text={'password':fixture['password'],'wrong-password':'invalidpassword','combined':fixture['password']+f'{otp_value(fixture):06}','wrong-otp-combined':fixture['password']+f'{(otp_value(fixture)+17)%1000000:06}','otp':f'{otp_value(fixture):06}','wrong-otp':f'{(otp_value(fixture)+17)%1000000:06}'}[kind]
  type_text(text);input_keys([28]);time.sleep(2)
  print('locked='+str(locked()))
 elif cmd=='status':print(json.dumps(dict(sid=active(),locked=locked())))
 else:raise ValueError(cmd)
if __name__=='__main__':main()
