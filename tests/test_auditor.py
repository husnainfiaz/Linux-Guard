import unittest,tempfile
from pathlib import Path
from auditor import Auditor,report
class AuditTests(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def write(self,path,value):
        p=self.root/path.lstrip('/');p.parent.mkdir(parents=True,exist_ok=True);p.write_text(value);return p
    def test_unknown_excluded(self):
        r=report([{'status':'pass'},{'status':'unknown'}],'fixture');self.assertEqual(r['pass_rate'],100);self.assertEqual(r['assessed'],1)
    def test_all_unknown(self):self.assertIsNone(report([{'status':'unknown'}],'fixture')['pass_rate'])
    def test_uid_zero(self):
        self.write('/etc/passwd','root:x:0:0::/root:/bin/bash\nother:x:0:0::/:/bin/sh\n');a=Auditor(self.root);a.accounts();self.assertEqual(a.checks[0]['status'],'fail')
    def test_kernel(self):
        self.write('/proc/sys/kernel/randomize_va_space','2');a=Auditor(self.root);a.sysctl('x','kernel.randomize_va_space',{'2'},'test');self.assertEqual(a.checks[0]['status'],'pass')
    def test_ssh(self):
        a=Auditor(self.root,runner=lambda args:'permitrootlogin no\npasswordauthentication yes\npermitemptypasswords no\n');a.ssh();self.assertEqual([x['status'] for x in a.checks],['pass','warn','pass'])
    def test_firewall_unknown(self):
        a=Auditor(self.root,runner=lambda args:None);a.firewall();self.assertEqual(a.checks[0]['status'],'unknown')
    def test_firewall_detected(self):
        a=Auditor(self.root,runner=lambda args:'Status: active\n' if args[0]=='ufw' else None);a.firewall();self.assertEqual(a.checks[0]['status'],'pass')
    def test_complete(self):self.assertEqual(len(Auditor(self.root).run()['checks']),14)
if __name__=='__main__':unittest.main()
