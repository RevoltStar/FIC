"""Read the actual OpenSSH QR in memory and verify enrollment via IPC."""
import base64
import pwd
import re
from urllib.parse import parse_qs, unquote, urlsplit
import pexpect
from stock_fixture import D, admin, current_step, demand, otp


def common_client(user, primary, known, key=None, *, terminal=(), command=None):
    args = ["-F","/dev/null","-o",f"UserKnownHostsFile={known}","-o","StrictHostKeyChecking=yes",
            "-o","IdentitiesOnly=yes","-o","ControlMaster=no","-o","NumberOfPasswordPrompts=1",
            "-o",f"PreferredAuthentications={primary},keyboard-interactive"]
    args += ["-i",str(key or D/"id")] if primary=="publickey" else ["-o","PubkeyAuthentication=no"]
    args += list(terminal)
    args += ["-l",user,"127.0.0.1",
             command or "printf 'FICMIXED %s %s\\n' \"$(id -un)\" \"$(id -u)\""]
    return pexpect.spawn("/usr/bin/ssh",args,encoding="utf-8",timeout=75,echo=False,dimensions=(80,160))


def zbar_decode_memory(raster,width):
    import ctypes as c
    library=c.CDLL("libzbar.so.0")
    void=c.c_void_p
    def function(name,result,*args):
        f=getattr(library,name)
        f.argtypes=list(args)
        f.restype=result
        return f
    scanner_create=function("zbar_image_scanner_create",void)
    scanner_destroy=function("zbar_image_scanner_destroy",None,void)
    configure=function("zbar_image_scanner_set_config",c.c_int,void,c.c_int,c.c_int,c.c_int)
    image_create=function("zbar_image_create",void)
    image_destroy=function("zbar_image_destroy",None,void)
    set_format=function("zbar_image_set_format",None,void,c.c_ulong)
    set_size=function("zbar_image_set_size",None,void,c.c_uint,c.c_uint)
    set_data=function("zbar_image_set_data",None,void,void,c.c_ulong,void)
    scan=function("zbar_scan_image",c.c_int,void,void)
    first=function("zbar_image_first_symbol",void,void)
    follow=function("zbar_symbol_next",void,void)
    symbol_type=function("zbar_symbol_get_type",c.c_int,void)
    size=function("zbar_symbol_get_data_length",c.c_uint,void)
    data=function("zbar_symbol_get_data",void,void)
    demand(len(raster)==width*width and 1<=width<=1256,"unexpected QR memory size")
    buffer=(c.c_ubyte*len(raster)).from_buffer(raster)
    scanner,image=scanner_create(),image_create()
    try:
        demand(scanner and image,"ZBar setup failed")
        # zbar enums: ZBAR_NONE=0 (all), ZBAR_CFG_ENABLE=0, ZBAR_QRCODE=64.
        demand(configure(scanner,0,0,0)==0 and configure(scanner,64,0,1)==0,"ZBar configuration unavailable")
        set_format(image,int.from_bytes(b"Y800","little"))
        set_size(image,width,width)
        set_data(image,c.cast(buffer,void),len(raster),None)
        demand(scan(scanner,image)==1,"independent decode of native SSH QR failed")
        symbol=first(image)
        demand(symbol and not follow(symbol) and symbol_type(symbol)==64,"unexpected decoded symbols")
        length=size(symbol)
        demand(0<length<=4096,"unexpected decoded QR size")
        return c.string_at(data(symbol),length)
    finally:
        if image: image_destroy(image)
        if scanner: scanner_destroy(scanner)

def qr_from_ssh_output(received,user,factor):
    demand(isinstance(received,str) and len(received)<40_000,"unexpected QR transcript size")
    # OpenSSH may insert empty lines between PAM_TEXT_INFO chunks; retain every
    # actual space in a QR row so losing its quiet zone cannot be called a pass.
    rows=re.findall(r"\|([ █▀▄]+)\|",received)
    demand(rows,"no native framed QR glyph rows")
    width=len(rows[0])
    demand(29<=width<=157 and width%4==1 and len(rows)==(width+1)//2
           and all(len(row)==width for row in rows),"incomplete native QR grid")
    modules=[]
    for row in rows:
        modules.append([glyph in "█▀" for glyph in row])
        modules.append([glyph in "█▄" for glyph in row])
    demand(not any(modules[-1]),"unexpected padding in final QR half-row")
    modules=modules[:width]
    demand(all(not modules[y][x] for y in range(width) for x in range(width)
               if min(y,x,width-1-y,width-1-x)<4),"native QR quiet zone changed")
    scale=8
    raster=bytearray()
    for line in modules:
        pixels=bytes(0 if dark else 255 for dark in line)
        expanded=bytes(channel for pixel in pixels for channel in [pixel]*scale)
        raster.extend(expanded*scale)
    try:
        # Independent ZBar through its C API: no process needs a named image
        # and the client-rendered luminance matrix remains only in memory.
        decoded=zbar_decode_memory(raster,width*scale)
    finally:
        raster[:]=b"\0"*len(raster)
    try:
        uri=urlsplit(decoded.decode().strip())
        fields=parse_qs(uri.query,strict_parsing=True)
        label=unquote(uri.path).removeprefix("/")
        demand(uri.scheme=="otpauth" and uri.netloc==factor.lower()
               and label.endswith(":"+user) and label.startswith("FIC-"),"unexpected native QR identity")
        demand(fields["issuer"]==[label.split(":",1)[0]] and fields["algorithm"]==["SHA1"]
               and fields["digits"]==["6"]
               and len(fields["secret"])==1,"unexpected native QR policy")
        if factor == "HOTP":
            demand(fields["counter"]==["0"] and "period" not in fields,"invalid HOTP QR counter")
        else:
            demand(fields["period"]==["30"] and "counter" not in fields,"invalid TOTP QR period")
        key=fields["secret"][0]
        demand(bool(re.fullmatch(r"[A-Z2-7]+",key)),"invalid QR secret alphabet")
        seed=base64.b32decode(key+"="*(-len(key)%8))
        demand(len(seed)==20,"unexpected QR secret width")
        match=re.search(r"Setup key:\s+([A-Z2-7]+)",received)
        if match: demand(match.group(1)==key,"QR and manual provisioning differ")
        return seed.hex()
    except (ValueError,UnicodeError,KeyError):
        raise RuntimeError("invalid QR provisioning format") from None

def verify_registration(user,uid):
    rows=admin("list")["entries"]
    demand(sum(row["uid"]==uid and row["user"]==user and row["state"]=="Confirmed" for row in rows)==1,
           "expected durable Confirmed enrollment")
    try:
        admin("token-status",uid=uid,user=user)
    except RuntimeError as error:
        demand(str(error)=="token-status: Registered","Grant not sealed after confirmation")
    else:
        raise RuntimeError("Grant still available after durable confirmation")

def enroll(user,primary,password,token,known,factor,key=None):
    client=common_client(user,primary,known,key)
    phase="password" if primary=="password" else "readiness"
    try:
        if primary=="password":
            client.expect(r"(?i)password:")
            client.sendline(password)
        phase="readiness"
        client.expect(r"Ready for SSH enrollment \(yes/no\):")
        print(f"native {primary} enrollment readiness prompt reached",flush=True)
        client.sendline("yes")
        phase="token"
        client.expect(r"(?i)enrollment token:")
        print(f"native {primary} enrollment token prompt reached",flush=True)
        client.sendline(token)
        phase="QR-confirm"
        client.expect(r"(?i)enrollment confirmation code:")
        print(f"native {primary} enrollment confirmation prompt reached",flush=True)
        seed=qr_from_ssh_output(client.before,user,factor)
        # Discard enrollment transcript before replying; never print pexpect logs.
        client.before=None
        step=0 if factor=="HOTP" else current_step()
        client.sendline(otp(seed,step))
        phase="same-session"
        uid=pwd.getpwnam(user).pw_uid
        client.expect(rf"(?m)^FICMIXED {re.escape(user)} {uid}\r?$")
        client.expect(pexpect.EOF)
        client.close()
        demand(client.exitstatus==0,"native enrollment session command failed")
        print(f"MIXED ENROLL {factor} {primary} QR and same session PASS",flush=True)
        return seed,step
    except pexpect.ExceptionPexpect as error:
        raise RuntimeError(f"{primary}: SSH enrollment stopped at {phase} ({type(error).__name__})") from None
    finally:
        client.close(force=True)
