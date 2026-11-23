import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

import logcheck as l


def web(ip='192.0.2.1',path='/',status=200):
    return f'{ip} - - [23/Nov/2026:12:00:00 +0000] "GET {path} HTTP/1.1" {status} 42'


def ssh(kind='Failed password',ip='192.0.2.1'):
    return f'Nov 23 12:00:00 server sshd[123]: {kind} for user from {ip} port 1234 ssh2'


class Analysis(unittest.TestCase):
    def test_web(self):
        r=l.analyze(web());self.assertEqual(r['web_requests'],1);self.assertEqual(r['statuses'],{'200':1})
        self.assertEqual(r['web_requests_by_ip'],[{'ip':'192.0.2.1','count':1}])

    def test_combined(self):
        r=l.analyze(web()+' "-" "browser"')
        self.assertEqual(r['web_requests'],1)

    def test_ipv6(self):
        self.assertEqual(l.analyze(web(ip='2001:db8::1'))['web_requests'],1)
        self.assertEqual(l.analyze(ssh(ip='2001:db8::1'))['ssh_failed'],1)

    def test_bad_web(self):
        for line in [web(ip='999.0.0.1'),web(ip='hostname'),web(status=999),web(status=99)]:
            with self.subTest(line=line):self.assertEqual(l.analyze(line)['unparsed'],1)

    def test_ssh_failed(self):
        for kind in ['Failed password','Failed publickey','Failed keyboard-interactive/pam']:
            r=l.analyze(ssh(kind));self.assertEqual(r['ssh_failed'],1)

    def test_invalid_user_failed(self):
        line=ssh().replace('for user','for invalid user bob')
        r=l.analyze(line);self.assertEqual(r['ssh_failed'],1);self.assertEqual(r['ssh_invalid_user'],0)

    def test_accepted(self):
        self.assertEqual(l.analyze(ssh('Accepted publickey'))['ssh_accepted'],1)
        self.assertEqual(l.analyze(ssh('Accepted password'))['ssh_accepted'],1)

    def test_invalid_user(self):
        line='sshd[1]: Invalid user bob from 192.0.2.5 port 22'
        self.assertEqual(l.analyze(line)['ssh_invalid_user'],1)

    def test_bad_ssh_ip(self):
        self.assertEqual(l.analyze(ssh(ip='999.1.2.3'))['unparsed'],1)

    def test_threshold(self):
        text='\n'.join([ssh()]*5+[ssh(ip='192.0.2.2')]*4)
        r=l.analyze(text)
        self.assertEqual(r['repeated_ssh_failures'],[{'ip':'192.0.2.1','count':5}])
        self.assertEqual(len(l.analyze(text,4)['repeated_ssh_failures']),2)

    def test_modes(self):
        text=web()+'\n'+ssh()
        self.assertEqual(l.analyze(text,mode='web')['ssh_failed'],0)
        self.assertEqual(l.analyze(text,mode='ssh')['web_requests'],0)
        self.assertEqual(l.analyze(text)['unparsed'],0)

    def test_blanks(self):
        r=l.analyze('\n  \nunknown\n')
        self.assertEqual(r['lines'],3);self.assertEqual(r['blank'],2);self.assertEqual(r['unparsed'],1)

    def test_patterns(self):
        for path in ['/.env','/.git/config','/wp-login.php','/xmlrpc.php','/phpmyadmin/index.php']:
            with self.subTest(path=path):self.assertIn('sensitive path probe pattern',l.analyze(web(path=path))['path_patterns'])
        for path in ['/../../etc/passwd','/%2e%2e/etc/passwd','/%252e%252e/etc/passwd','/..\\etc/passwd']:
            with self.subTest(path=path):self.assertIn('path traversal pattern',l.analyze(web(path=path))['path_patterns'])

    def test_query_not_path(self):
        self.assertEqual(l.path_flags('/search?q=/.env'),[])

    def test_absolute_url(self):
        self.assertIn('sensitive path probe pattern',l.path_flags('https://example.com/.env'))

    def test_empty(self):
        self.assertEqual(l.analyze('')['lines'],0)

    def test_options(self):
        for n in [0,-1,100001,True,1.5]:
            with self.subTest(threshold=n),self.assertRaises(l.LogError):l.analyze('',threshold=n)
        with self.assertRaises(l.LogError):l.analyze('',mode='anything')

    def test_limits(self):
        with self.assertRaises(l.LogError):l.analyze('a'*(l.MAX_BYTES+1))
        with self.assertRaises(l.LogError):l.analyze('x\n'*(l.MAX_LINES+1))

    def test_no_network(self):
        with patch('socket.getaddrinfo',side_effect=AssertionError('network')):
            self.assertEqual(l.analyze(web())['web_requests'],1)

    def test_no_raw_paths_or_users_in_output(self):
        r=json.dumps(l.analyze(ssh().replace('for user','for secretname')+'\n'+web(path='/private?token=secretvalue')))
        self.assertNotIn('secretname',r);self.assertNotIn('secretvalue',r)


class CLI(unittest.TestCase):
    def call(self,args,data):
        return subprocess.run([sys.executable,os.path.join(os.path.dirname(__file__),'logcheck.py')]+args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE)

    def test_json(self):
        p=self.call(['--json'],web().encode());self.assertEqual(p.returncode,0);self.assertEqual(json.loads(p.stdout)['web_requests'],1)

    def test_no_match(self):
        self.assertEqual(self.call([],b'unknown').returncode,1)

    def test_error(self):
        p=self.call(['--json'],b'\xff');self.assertEqual(p.returncode,2);self.assertIn('error',json.loads(p.stdout))

    def test_missing(self):
        self.assertEqual(self.call(['/no/such/file'],b'').returncode,2)


if __name__=='__main__':unittest.main()
