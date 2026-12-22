"""Install the hardware panel into a compatible LastOS console on DE."""
import fcntl
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

BIN = Path('/usr/local/sbin/lastos')
HOME = Path('/root/lastos-hw-v1')
RPS = 'https://raw.githubusercontent.com/viuwsiw/LastVN/5dc012a3c7065a735e1e6e9ae637042f2ffa6168/qos/rps_trial.py'
SHA = 'a7c177861c5e936d9fc4d2fddb03299a6090145a0b56a38746b529b312b378d4'

PANEL = '''
    def sample_cores(self):
        rows = {}
        for line in read_system_file("/proc/stat").splitlines():
            fields = line.split()
            if len(fields) >= 9 and fields[0].startswith("cpu") and fields[0][3:].isdigit():
                v = list(map(int, fields[1:9]))
                rows[fields[0]] = (sum(v), v[3]+v[4], v[7], v[6])
        self.core_lines = []
        previous = getattr(self, "core_ticks", {})
        for name, ticks in rows.items():
            total, idle, steal, soft = [n-p for n,p in zip(ticks, previous.get(name,ticks))]
            if total <= 0:
                self.core_lines.append(name+"    …")
            else:
                busy = max(0, total-idle-steal)
                self.core_lines.append(f"{name}   {100*busy/total:5.1f}%   {100*soft/total:5.1f}%   {100*steal/total:5.1f}%")
        self.core_ticks = rows

    def draw_hardware(self, height):
        self.put(7, 2, "vCPU   Занято   SoftIRQ   Steal", curses.A_BOLD)
        for i, line in enumerate(self.core_lines[:height-13]):
            self.put(8+i, 2, line)
        path = "/sys/class/net/net0/queues/rx-0/rps_cpus"
        value = read_system_file(path).replace(",", "")
        try:
            bits = int(value,16)
            cpus = ",".join(str(i) for i in range(bits.bit_length()) if bits & (1<<i))
        except ValueError:
            cpus = "нет данных"
        self.put(height-5, 2, "net0 RX0 · RPS " + (cpus or "выкл"))
        self.put(height-4, 2, "I Службы и CPU    D Назад")
        self.put(height-3, 2, "G RPS на 5 минут    B Откат RPS")
        self.put(height-2, 2, self.message)
        self.screen.refresh()

    def hardware_key(self, key):
        action = {ord("g"):"game",ord("b"):"rollback",ord("i"):"status"}.get(key)
        if not action:
            return
        if os.geteuid():
            self.message = "Нужны права root"
            return
        if action != "status":
            self.message = ("RPS на 5 минут?" if action == "game" else "Откатить пробу RPS?") + " Y да / N нет"
            self.draw_dashboard()
            self.screen.timeout(-1)
            try:
                accepted = self.screen.getch() in (ord("y"),ord("Y"))
            finally:
                self.screen.timeout(500)
            self.message = ""
            if not accepted:
                return
        code, output = command("/usr/bin/python3","-IB","/root/lastos-hw-v1/rps.py",action,timeout=70)
        self.show_output("Linux · " + ("ошибка" if code else action), output)

'''


def patch(text):
    edits = [
        ('    def restart_service(self):', PANEL+'    def restart_service(self):'),
        ('        self.memory = memory_usage()', '        self.sample_cores()\n        self.memory = memory_usage()'),
        ('        self.put(6, 2, "D Сервисы   U Пользователи   S Безопасность")',
         '''        self.put(6, 2, "D Службы  U Люди  S Защита  H Железо")
        if self.panel == "hardware":
            self.draw_hardware(height)
            return'''),
        ('            if self.panel != "services":',
         '''            if key in (ord("h"), ord("H")):
                self.panel = "hardware"
                self.message = ""
                continue
            if self.panel == "hardware":
                self.hardware_key(key+32 if 65 <= key <= 90 else key)
                continue
            if self.panel != "services":''')]
    for old,new in edits:
        if text.count(old)!=1:
            raise ValueError('INCOMPATIBLE_CONSOLE')
        text=text.replace(old,new)
    compile(text,str(BIN),'exec')
    return text


def write(path,data,mode):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(data)
        f.flush()
        os.fchmod(f.fileno(),mode)
        os.fsync(f.fileno())
    os.replace(f.name,path)


def install(action):
    if BIN.is_symlink() or not BIN.is_file() or BIN.stat().st_uid or BIN.stat().st_mode & 0o022:
        raise ValueError('UNEXPECTED_LASTOS')
    current=BIN.read_bytes()
    backup=HOME/'original'
    if action=='rollback':
        before=backup.read_bytes()
        after=patch(before.decode()).encode()
        target=before
    else:
        if b'def draw_hardware(' in current:
            if not backup.is_file() or patch(backup.read_text()).encode()!=current:
                raise ValueError('OTHER_HARDWARE_VERSION')
            print('LASTOS_HW_ALREADY_INSTALLED')
            return
        before=current
        after=patch(before.decode()).encode()
        if backup.exists() and backup.read_bytes()!=before:
            raise ValueError('BACKUP_CONFLICT')
        helper=subprocess.check_output(['curl','-q','-fsSL','--proto','=https','--max-time','25',RPS])
        if hashlib.sha256(helper).hexdigest()!=SHA:
            raise ValueError('RPS_HASH_MISMATCH')
        compile(helper,'rps.py','exec')
        write(backup,before,0o600)
        write(HOME/'update.py',Path(__file__).read_bytes(),0o600)
        write(HOME/'rps.py',helper,0o600)
        target=after
    if current not in (before,after) or BIN.read_bytes()!=current:
        raise ValueError('CONSOLE_CHANGED')
    if target!=current:
        write(BIN,target,BIN.stat().st_mode & 0o777)
    print('LASTOS_HW_READY' if action=='apply' else 'LASTOS_HW_RESTORED')


if __name__=='__main__':
    if sys.argv[1:] not in (['apply'],['rollback']):
        sys.exit('apply | rollback')
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE_ROOT_REQUIRED')
    os.umask(0o077)
    HOME.mkdir(mode=0o700,exist_ok=True)
    if HOME.is_symlink() or HOME.stat().st_uid or HOME.stat().st_mode & 0o077:
        sys.exit('UNSAFE_DIRECTORY')
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        try:
            install(sys.argv[1])
        except (ValueError,OSError,subprocess.SubprocessError) as exc:
            sys.exit('LASTOS_HW_STOPPED '+str(exc))
