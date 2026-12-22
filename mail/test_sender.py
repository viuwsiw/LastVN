import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'portal'))
import portal
from mail import de


class Sender(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder=Path(tmp.name)
        self.enterContext(patch.dict(os.environ,CREDENTIALS_DIRECTORY=tmp.name,LASTVN_MX_ENABLED='1'))
        self.smtp=self.enterContext(patch('smtplib.SMTP_SSL'))
        self.smtp.return_value.send_message.return_value={}
        self.smtp.return_value.__enter__.return_value=self.smtp.return_value
        self.old='old@example.org'
        (self.folder/'smtp.json').write_text(json.dumps(dict(mail=self.old,password='old',postbox={'sender':self.old})))
        (self.folder/'support.json').write_text(json.dumps(dict(mail=de.USER,password='fixture',smtp_host=de.HOST)))

    def test_reset_and_question(self):
        portal.send('recipient@example.org','reset','999999')
        portal.send_question('user@example.org','topic','body')
        for call,rcpt in zip(self.smtp.return_value.send_message.call_args_list,['recipient@example.org',self.old],strict=True):
            msg=call.args[0]
            self.assertEqual(call.kwargs,dict(from_addr=de.USER,to_addrs=[rcpt]))
            self.assertEqual(msg['From'].addresses[0].addr_spec,de.USER)
            self.assertEqual(msg['To'],rcpt)
        self.assertEqual(msg['Reply-To'],'user@example.org')
        self.assertEqual(self.smtp.call_args.args,(de.HOST,465))
        self.smtp.return_value.login.assert_called_with(de.USER,'fixture')

    def test_alert(self):
        alerts=runpy.run_path(str(ROOT/'lastvn-mail.py'))
        alerts['send'](alerts['read_cfg'](),'subject','body','<test@lastvn.ru>')
        msg=self.smtp.return_value.send_message.call_args.args[0]
        self.assertEqual(msg['From'],de.USER)
        self.assertEqual(msg['To'],self.old)
        self.assertEqual(self.smtp.call_args.args,(de.HOST,465))

    def test_disabled_or_invalid(self):
        with patch.dict(os.environ,LASTVN_MX_ENABLED='0'):
            self.assertEqual(portal.delivery.config()['postbox']['sender'],self.old)
        (self.folder/'support.json').write_text('{}')
        with self.assertRaises(ValueError):
            portal.send('recipient@example.org','reset','999999')
        self.smtp.assert_not_called()

    def test_repeat(self):
        with patch.object(de,'PORTAL',ROOT/'portal'),patch.object(de,'ALERT_FILE',ROOT/'lastvn-mail.py'):
            self.assertEqual(de.sender_files([de.APP,de.ALERT]),{})

    def test_failed_activation_restores_files_and_existing_override(self):
        support=self.folder/'support.json'
        support.chmod(0o600)
        delivery=self.folder/'delivery.py'
        delivery.write_text('old')
        def override(name):
            return self.folder/(name+'.conf')
        original=f'[Service]\nEnvironment=LASTVN_MX_ENABLED=1\nLoadCredential=support.json:{support}\n'
        override(de.ALERT).write_text(original)
        self.enterContext(patch.multiple(de,ROOT=self.folder,BACK=self.folder/'backup',
                                        SECRET=support,drop=override))
        self.enterContext(patch.object(de,'active',return_value=True))
        self.enterContext(patch.object(de,'sender_files',return_value={delivery:'new'}))
        self.enterContext(patch.object(de,'gate'))
        restart=self.enterContext(patch.object(de,'restart'))
        verify=self.enterContext(patch.object(de,'verify_sender',side_effect=RuntimeError('SMTP test')))
        real_stat=Path.stat
        def stat(p,*args,**kwargs):
            st=real_stat(p,*args,**kwargs)
            if p==support:
                return os.stat_result((*st[:4],0,*st[5:]))
            return st
        with patch.object(Path,'stat',stat),self.assertRaisesRegex(RuntimeError,'SMTP test'):
            de.activate()
        verify.assert_called_once()
        self.assertEqual(delivery.read_text(),'old')
        self.assertEqual(override(de.ALERT).read_text(),original)
        self.assertFalse(override(de.APP).exists())
        self.assertEqual(restart.call_count,2)
