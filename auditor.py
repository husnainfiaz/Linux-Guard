"""Read-only Linux hardening checks. Never modifies configuration or runs sudo."""
import datetime, os, platform, shutil, stat, subprocess, json, re
from pathlib import Path

class Auditor:
    def __init__(self,root='/',runner=None):
        self.root=Path(root);self.runner=runner or self.command;self.checks=[]
    def path(self,name):return self.root/name.lstrip('/')
    def read(self,name):
        try:return self.path(name).read_text(encoding='utf-8',errors='replace').strip()
        except OSError:return None
    def command(self,args):
        if self.root!=Path('/') or not shutil.which(args[0]):return None
        try:
            p=subprocess.run(args,capture_output=True,text=True,timeout=5,check=False,env={**os.environ,'LC_ALL':'C'})
            return p.stdout if p.returncode==0 else None
        except (OSError,subprocess.TimeoutExpired):return None
    def add(self,id,category,title,status,evidence,recommendation):
        self.checks.append(dict(id=id,category=category,title=title,status=status,evidence=evidence,recommendation=recommendation))
    def permissions(self,id,name,forbidden,recommendation):
        try:
            s=self.path(name).stat();mode=stat.S_IMODE(s.st_mode);ok=not(mode&forbidden) and s.st_uid==0
            self.add(id,'Permissions',name,'pass' if ok else 'fail',f'Mode {mode:04o}; owner UID {s.st_uid}',recommendation)
        except OSError:self.add(id,'Permissions',name,'unknown','Missing or inaccessible.',recommendation)
    def sysctl(self,id,name,acceptable,recommendation):
        val=self.read('/proc/sys/'+name.replace('.','/'));self.add(id,'Kernel',name,'unknown' if val is None else 'pass' if val in acceptable else 'warn',val if val is not None else 'Unavailable.',recommendation)
    def ssh(self):
        config=self.runner(['sshd','-T'])
        settings={}
        if config:
            for line in config.splitlines():
                k,sep,v=line.partition(' ')
                if sep:settings[k.lower()]=v.strip().lower()
        for id,key,allowed,rec in [('SSH-01','permitrootlogin',{'no'},'Disable direct root SSH login if not required; verify access first.'),('SSH-02','passwordauthentication',{'no'},'Prefer key-based authentication after verifying an alternate login method.'),('SSH-03','permitemptypasswords',{'no'},'Disallow empty SSH passwords.')]:
            val=settings.get(key);self.add(id,'SSH',key,'unknown' if val is None else 'pass' if val in allowed else 'warn',val if val is not None else 'Effective configuration unavailable (sshd missing or insufficient permissions).',rec)
    def firewall(self):
        ufw=self.runner(['ufw','status']);nft=self.runner(['nft','list','ruleset']);iptables=self.runner(['iptables','-S']);ip6tables=self.runner(['ip6tables','-S'])
        if ufw and re.search(r'^Status:\s*active\s*$',ufw,re.M|re.I): status='pass';ev='UFW reports active; rule effectiveness not assessed.'
        elif nft and re.search(r'\bhook\s+input\b',nft):status='pass';ev='nftables input hook detected; rule effectiveness not assessed.'
        elif any(x and (re.search(r'^-P INPUT (DROP|REJECT)',x,re.M) or re.search(r'^-A INPUT ',x,re.M)) for x in (iptables,ip6tables)):status='pass';ev='iptables input filtering detected; rule effectiveness not assessed.'
        elif any(x is not None for x in (ufw,nft,iptables,ip6tables)):status='warn';ev='No input filtering observed in readable output; other backends may be inaccessible.'
        else:status='unknown';ev='Firewall status unavailable without supported tools or privileges.'
        self.add('NET-01','Network','Host firewall presence',status,ev,'Review inbound filtering and required services manually; do not enable a firewall blindly.')
    def accounts(self):
        data=self.read('/etc/passwd');count=0
        if data is not None:
            for line in data.splitlines():
                fields=line.split(':')
                if len(fields)>=7 and fields[2]=='0':count+=1
        self.add('ACC-01','Accounts','UID 0 account count','unknown' if data is None else 'pass' if count==1 else 'fail',f'{count} UID 0 accounts' if data is not None else 'Account database unreadable.','Investigate unexpected UID 0 accounts with the system administrator.')
    def run(self):
        self.checks=[]
        self.permissions('FS-01','/etc/passwd',0o022,'Keep root ownership and prohibit group/other writes.')
        self.permissions('FS-02','/etc/shadow',0o037,'Restrict access to root and the distribution-approved shadow group.')
        self.permissions('FS-03','/etc/sudoers',0o022,'Keep root ownership and remove group/other write permissions; use visudo for changes.')
        self.sysctl('KRN-01','kernel.randomize_va_space',{'2'},'Use full ASLR where supported.')
        self.sysctl('KRN-02','kernel.kptr_restrict',{'1','2'},'Restrict kernel pointer exposure.')
        self.sysctl('KRN-03','kernel.dmesg_restrict',{'1'},'Restrict unprivileged kernel log access.')
        self.sysctl('NET-02','net.ipv4.conf.all.accept_redirects',{'0'},'Review ICMP redirect acceptance for the host role.')
        self.sysctl('NET-03','net.ipv4.conf.all.accept_source_route',{'0'},'Disable source routing unless specifically required.')
        self.accounts();self.ssh();self.firewall()
        updates=self.runner(['apt','list','--upgradable'])
        if updates is None:status='unknown';ev='APT cache unavailable or unsupported distribution.'
        else:
            n=sum(1 for l in updates.splitlines() if '[upgradable from:' in l);status='warn' if n else 'pass';ev=f'{n} package updates listed in the local APT cache; freshness not verified.'
        self.add('PKG-01','Maintenance','Pending package updates',status,ev,'Refresh package metadata and review security updates separately using your normal maintenance process.')
        return report(self.checks,'Local Linux host')

def report(checks,source):
    counts={k:sum(c['status']==k for c in checks) for k in ('pass','warn','fail','unknown')}
    assessed=counts['pass']+counts['warn']+counts['fail']
    return {'source':source,'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),'counts':counts,'assessed':assessed,'pass_rate':round(100*counts['pass']/assessed) if assessed else None,'checks':checks,'notes':['Pass rate is the fraction of assessed checks marked pass, not a security or compliance score. Unknown checks are excluded.','Checks are illustrative, not a full CIS or compliance benchmark. Review warnings in the context of the host role.','SSH checks use global effective settings when readable; Match blocks and all interface-specific kernel settings are not exhaustively assessed.','No configuration changes, privilege escalation or external network requests are performed by the auditor.']}

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.parse_args();print(json.dumps(Auditor().run(),indent=2))
