"""MEGA router flows use real shell/jobs and binary files, with a fake service CLI."""
import contextlib
import hashlib
import io
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from relay import mega,scp
from relay.engine import Runner
from relay.model import Artifact,Problem,Pending,parse_route
from relay.ui import UI
import test_integration as integration

CLI=r'''#!/usr/bin/env python3
import os,pathlib,shutil,sys,json
root=pathlib.Path(__file__).resolve().parents[1]
cloud=root/'mega-cloud';cloud.mkdir(exist_ok=True)
args=sys.argv[1:];cmd=args.pop(0)
mode=(root/'mega-mode').read_text() if (root/'mega-mode').exists() else ''
account=root/'mega-account'
with (root/'mega-environments').open('a') as f:f.write(json.dumps([cmd,os.environ.get('HOME')])+'\n')
def remote(path):
 assert path.startswith('/') and '..' not in path.split('/')
 return cloud/path.lstrip('/')
if cmd=='whoami':
 if not account.exists():print('Not logged in.',file=sys.stderr);sys.exit(54)
 print('Account e-mail: '+account.read_text());sys.exit(0)
if cmd=='login':
 args=[a for a in args if not a.startswith('--auth-code=')]
 if args!=['lab@example.test',"secret'$(touch BAD)"]:print('Invalid email or password',file=sys.stderr);sys.exit(1)
 account.write_text(args[0]);print('Login complete');sys.exit(0)
if not account.exists():print('Not logged in.',file=sys.stderr);sys.exit(54)
https=pathlib.Path(os.environ['HOME'])/'.megaCmd/https-test-state'
if cmd=='https':
 if mode=='https-error':print('HTTPS configuration failed',file=sys.stderr);sys.exit(1)
 if args==['on']:
  https.write_text('on');print('File transfer now uses HTTPS');sys.exit(0)
 print('File transfer is done using '+('HTTP' if mode=='https-unconfirmed' or not https.exists() else 'HTTPS'))
 sys.exit(0)
if cmd in ('put','get'):
 assert https.exists() and https.read_text()=='on','HTTPS was not enabled before payload'
 # Simulate a changed service preference between operations: every new
 # transfer must explicitly enable it again, including upload read-back.
 https.unlink()
if cmd=='mkdir':
 with (root/'mega-mkdirs').open('a') as f:f.write(args[-1]+'\n')
 remote(args[-1]).mkdir(parents=True,exist_ok=True)
elif cmd=='ls':
 if mode=='ls-error':print('Connection failed',file=sys.stderr);sys.exit(1)
 if not remote(args[-1]).exists():print('Could not find path',file=sys.stderr);sys.exit(53)
 print(remote(args[-1]).name)
elif cmd=='transfers':
 print('TYPE TAG SOURCEPATH DESTINYPATH PROGRESS STATE')
 state=root/'mega-status.json'
 for row in json.loads(state.read_text()) if state.exists() else []:
  print(' '.join(str(x) for x in row))
elif cmd=='put':
 source=pathlib.Path(args[0]);dest=remote(args[1])
 assert not args[1].endswith('/')
 with (root/'mega-local-sources').open('a') as f:f.write(str(source)+'\n')
 with (root/'mega-puts').open('a') as f:f.write('put\n')
 if dest.exists():raise AssertionError('duplicate put')
 dest.write_bytes(source.read_bytes()+(b'bad' if mode=='bad-put' else b''))
 status=root/'mega-status.json'
 rows=json.loads(status.read_text()) if status.exists() else []
 rows.append(['U',len(rows)+1,str(source).removeprefix(str(root)),str(pathlib.PurePosixPath(args[1]).parent),'100.00% of 1 MB','COMPLETED'])
 status.write_text(json.dumps(rows))
elif cmd=='get':
 source=remote(args[0]);dest=pathlib.Path(args[1])/source.name
 if not source.is_file():print('File not found',file=sys.stderr);sys.exit(1)
 if dest.exists():raise AssertionError('get would overwrite')
 with (root/'mega-gets').open('a') as f:f.write('get\n')
 dest.write_bytes(source.read_bytes()+(b'bad' if mode=='bad-get' else b''))
 if mode=='partial-get':
  dest.write_bytes(b'partial');print('transfer failed',file=sys.stderr);sys.exit(1)
 status=root/'mega-status.json'
 rows=json.loads(status.read_text()) if status.exists() else []
 rows.append(['D',len(rows)+1,args[0],str(dest).removeprefix(str(root)),'100.00% of 1 MB','COMPLETED'])
 status.write_text(json.dumps(rows))
else:raise AssertionError(cmd)
'''


class Flows(unittest.TestCase):
    def setUp(self):
        integration.Integration.setUp(self)
        for directory in ('home','opt/root'):(self.root/directory).mkdir(exist_ok=True)
        home_patch=patch.dict(os.environ,{'HOME':str(self.root/'home')})
        home_patch.start();self.patches.append(home_patch)
        for name in ('mega-exec','mega-cmd-server'):
            path=self.root/'bin'/name;path.write_text(CLI);path.chmod(0o700)
        self.ctx.mega_credentials=dict(email='lab@example.test',password="secret'$(touch BAD)")
        self.ctx.secrets.append(self.ctx.mega_credentials['password'])
        self.ui.mega_code=lambda:''
        # Exercise >4095-byte, non-text media through both cloud directions.
        self.data=bytes(range(256))*30
        self.md5=hashlib.md5(self.data).hexdigest()
    tearDown=integration.Integration.tearDown
    source=integration.Integration.source

    def test_full_asus_mega_netcraze_route_binary_and_source_cleanup(self):
        self.data=(bytes(range(256))*11232)[:2875289]
        self.md5=hashlib.md5(self.data).hexdigest()
        (self.root/'tmp/test.bin').write_bytes(self.data)
        runner=Runner(self.ui,self.backend,parse_route('asus,mega,netcraze'))
        runner.current=self.source('asus','/tmp/test.bin')
        with contextlib.redirect_stdout(io.StringIO()):result=runner.run()
        self.assertEqual((self.root/'opt/transfer/test.bin').read_bytes(),self.data)
        self.assertFalse((self.root/'tmp/test.bin').exists())
        self.assertEqual(result.node,'netcraze');self.assertEqual(runner.completed,2)
        self.assertEqual((self.root/'mega-puts').read_text(),'put\n')
        self.assertEqual((self.root/'mega-gets').read_text(),'get\nget\n')
        self.assertEqual(len(list((self.root/'mega-cloud').rglob('test.bin'))),1)
        self.assertFalse(list(self.root.rglob('mega-auth-*')))
        self.assertFalse(list(self.root.rglob('BAD')))

    def test_netcraze_upload_and_asus_download_preserve_cloud(self):
        (self.root/'opt/transfer/test.bin').write_bytes(self.data)
        source=self.source('netcraze','/opt/transfer/test.bin');tx={}
        with contextlib.redirect_stdout(io.StringIO()):cloud=self.backend.transfer(source,'mega',tx)
        self.assertEqual(cloud.node,'mega')
        tx['verified_result']=True
        self.backend.remove_source(source,tx);self.backend.cleanup_step(tx)
        self.assertFalse((self.root/'opt/transfer/test.bin').exists())
        tx={}
        with contextlib.redirect_stdout(io.StringIO()):copy=self.backend.transfer(cloud,'asus',tx)
        self.assertEqual((self.root/copy.path.lstrip('/')).read_bytes(),self.data)
        self.assertTrue((self.root/'mega-cloud'/cloud.path.lstrip('/')).is_file())

    def test_netcraze_uses_writable_entware_home_with_ndms_home_slash(self):
        (self.root/'opt/transfer/test.bin').write_bytes(self.data)
        with patch.dict(os.environ,{'HOME':'/'}),contextlib.redirect_stdout(io.StringIO()):
            result=self.backend.transfer(self.source('netcraze','/opt/transfer/test.bin'),'mega',{})
            self.assertEqual(os.environ['HOME'],'/')
        self.assertEqual(result.path,'/test.bin')
        cache=self.root/'opt/root/.megaCmd'
        self.assertTrue(cache.is_dir())
        self.assertFalse(list(cache.glob('.relay-probe-*')))
        import json
        calls=[json.loads(line) for line in (self.root/'mega-environments').read_text().splitlines()]
        self.assertTrue({'whoami','login','transfers','put','get'}.issubset({cmd for cmd,home in calls}))
        self.assertTrue(all(home==str(self.root/'opt/root') for cmd,home in calls))

    def test_netcraze_cache_symlink_is_refused_without_touching_target(self):
        target=self.root/'home/private';target.mkdir();(target/'session').write_text('KEEP')
        (self.root/'opt/root/.megaCmd').symlink_to(target,target_is_directory=True)
        task=self.ctx.task({},'mega','netcraze')
        with self.assertRaisesRegex(scp.Error,'проверка записи'):
            mega.prepare(task)
        self.assertEqual((target/'session').read_text(),'KEEP')

    def test_netcraze_existing_session_and_lock_files_are_preserved(self):
        cache=self.root/'opt/root/.megaCmd';cache.mkdir()
        for name in ('session','lock','megacmd.cfg'):(cache/name).write_text('KEEP')
        task=self.ctx.task({},'mega','netcraze')
        mega.prepare(task)
        for name in ('session','lock','megacmd.cfg'):self.assertEqual((cache/name).read_text(),'KEEP')

    def test_https_failure_blocks_upload_and_keeps_source(self):
        for mode in ('https-error','https-unconfirmed'):
            with self.subTest(mode=mode):
                (self.root/'mega-mode').write_text(mode)
                (self.root/'tmp/test.bin').write_bytes(self.data)
                with contextlib.redirect_stdout(io.StringIO()),self.assertRaises(scp.Error):
                    self.backend.transfer(self.source('asus','/tmp/test.bin'),'mega',{})
                self.assertTrue((self.root/'tmp/test.bin').exists())
                self.assertFalse((self.root/'mega-puts').exists())

    def test_https_failure_blocks_download_without_publishing_destination(self):
        remote=self.root/'mega-cloud/test.bin';remote.parent.mkdir(exist_ok=True);remote.write_bytes(self.data)
        source=Artifact('mega','/test.bin','test.bin',len(self.data),self.md5)
        for mode in ('https-error','https-unconfirmed'):
            with self.subTest(mode=mode):
                (self.root/'mega-mode').write_text(mode)
                with contextlib.redirect_stdout(io.StringIO()),self.assertRaises(scp.Error):
                    self.backend.transfer(source,'netcraze',{})
                self.assertFalse((self.root/'opt/transfer/test.bin').exists())
                self.assertFalse((self.root/'mega-gets').exists())
                self.assertEqual(remote.read_bytes(),self.data)

    def test_corrupt_upload_keeps_source_and_does_not_reupload_on_retry(self):
        (self.root/'tmp/test.bin').write_bytes(self.data)
        (self.root/'mega-mode').write_text('bad-put');tx={}
        source=self.source('asus','/tmp/test.bin')
        with contextlib.redirect_stdout(io.StringIO()),self.assertRaisesRegex(scp.Error,'MD5'):
            self.backend.transfer(source,'mega',tx)
        self.assertTrue((self.root/'tmp/test.bin').exists())
        (self.root/'mega-mode').unlink()
        with contextlib.redirect_stdout(io.StringIO()),self.assertRaisesRegex(scp.Error,'MD5'):
            self.backend.transfer(source,'mega',tx)
        self.assertEqual((self.root/'mega-puts').read_text(),'put\n')

    def test_upload_retry_after_lost_ack_verifies_old_object_without_second_put(self):
        (self.root/'tmp/test.bin').write_bytes(self.data)
        source=self.source('asus','/tmp/test.bin');tx={}
        def lose(client,*args,**kw):raise scp.Lost('reply lost')
        with patch.object(mega.Client,'fetch',lose),contextlib.redirect_stdout(io.StringIO()),self.assertRaises(scp.Lost):
            self.backend.transfer(source,'mega',tx)
        with contextlib.redirect_stdout(io.StringIO()):result=self.backend.transfer(source,'mega',tx)
        self.assertEqual(result.path,tx['mega_remote'])
        self.assertEqual((self.root/'mega-puts').read_text(),'put\n')
        self.assertTrue((self.root/'tmp/test.bin').exists())

    def test_partial_download_never_publishes_and_retry_uses_new_stage(self):
        remote=self.root/'mega-cloud/router-relay/test.bin';remote.parent.mkdir(parents=True)
        remote.write_bytes(self.data)
        source=Artifact('mega','/router-relay/test.bin','test.bin',len(self.data),self.md5)
        (self.root/'mega-mode').write_text('partial-get');tx={}
        with contextlib.redirect_stdout(io.StringIO()),self.assertRaises(scp.Error):
            self.backend.transfer(source,'netcraze',tx)
        self.assertFalse((self.root/'opt/transfer/test.bin').exists())
        (self.root/'mega-mode').unlink()
        with contextlib.redirect_stdout(io.StringIO()):result=self.backend.transfer(source,'netcraze',tx)
        self.assertEqual((self.root/'opt/transfer/test.bin').read_bytes(),self.data)
        self.assertEqual(result.md5,self.md5)
        self.assertEqual((self.root/'mega-gets').read_text(),'get\nget\n')

    def test_existing_destination_is_not_overwritten(self):
        (self.root/'opt/transfer/test.bin').write_bytes(b'existing')
        source=Artifact('mega','/router-relay/test.bin','test.bin',len(self.data),self.md5)
        with contextlib.redirect_stdout(io.StringIO()),self.assertRaisesRegex(Problem,'уже существует'):
            self.backend.transfer(source,'netcraze',{})
        self.assertEqual((self.root/'opt/transfer/test.bin').read_bytes(),b'existing')
        self.assertFalse((self.root/'mega-gets').exists())

    def test_root_is_default_and_put_reads_original_without_ln(self):
        (self.root/'tmp/test.bin').write_bytes(self.data)
        original=integration.Control.run
        def no_ln(control,command,*args,**kw):
            if 'ln ' in command:raise scp.Error('ASUS ln -T: invalid option')
            return original(control,command,*args,**kw)
        with patch.object(integration.Control,'run',no_ln),contextlib.redirect_stdout(io.StringIO()):
            result=self.backend.transfer(self.source('asus','/tmp/test.bin'),'mega',{})
        self.assertEqual(result.path,'/test.bin')
        self.assertEqual((self.root/'mega-cloud/test.bin').read_bytes(),self.data)
        self.assertEqual((self.root/'mega-local-sources').read_text(),str(self.root/'tmp/test.bin')+'\n')
        self.assertFalse((self.root/'mega-mkdirs').exists())

    def test_two_uploads_use_one_relay_directory_without_subdirectories(self):
        (self.root/'tmp/test.bin').write_bytes(self.data)
        for name in ('one.docx','two.docx'):
            tx={'mega_name':name,'mega_folder':'/relay'}
            with contextlib.redirect_stdout(io.StringIO()):
                result=self.backend.transfer(self.source('asus','/tmp/test.bin'),'mega',tx)
            self.assertEqual(result.path,'/relay/'+name)
            tx['verified_result']=True;self.backend.cleanup_step(tx)
        self.assertEqual({p.name for p in (self.root/'mega-cloud/relay').iterdir()},{'one.docx','two.docx'})
        self.assertEqual({p for p in (self.root/'mega-cloud').rglob('*') if p.is_dir()},
                         {self.root/'mega-cloud/relay'})

    def test_existing_cloud_file_is_never_replaced(self):
        cloud=self.root/'mega-cloud/test.bin';cloud.parent.mkdir(parents=True)
        cloud.write_bytes(b'previous cloud copy')
        (self.root/'tmp/test.bin').write_bytes(self.data)
        with contextlib.redirect_stdout(io.StringIO()),self.assertRaisesRegex(scp.Error,'уже занято'):
            self.backend.transfer(self.source('asus','/tmp/test.bin'),'mega',{})
        self.assertEqual(cloud.read_bytes(),b'previous cloud copy')
        self.assertEqual((self.root/'tmp/test.bin').read_bytes(),self.data)
        self.assertFalse((self.root/'mega-puts').exists())

    def test_failed_cloud_lookup_does_not_authorize_put(self):
        (self.root/'mega-mode').write_text('ls-error')
        (self.root/'tmp/test.bin').write_bytes(self.data)
        with contextlib.redirect_stdout(io.StringIO()),self.assertRaisesRegex(scp.Error,'Connection failed'):
            self.backend.transfer(self.source('asus','/tmp/test.bin'),'mega',{})
        self.assertFalse((self.root/'mega-puts').exists())

    def test_readback_failure_reports_put_output_and_stage(self):
        (self.root/'tmp/test.bin').write_bytes(self.data)
        (self.root/'mega-mode').write_text('bad-get')
        original=mega.Client.transfer
        def log_put(client,command,label,*args,**kwargs):
            result=original(client,command,label,*args,**kwargs)
            return result+'Upload completed: /test.bin' if 'mega-exec put ' in command else result
        with patch.object(mega.Client,'transfer',log_put),contextlib.redirect_stdout(io.StringIO()),self.assertRaises(scp.Error) as error:
            self.backend.transfer(self.source('asus','/tmp/test.bin'),'mega',{})
        self.assertIn('обратное скачивание',str(error.exception))
        self.assertIn('Upload completed: /test.bin',str(error.exception))
        self.assertTrue((self.root/'tmp/test.bin').exists())

    def test_file_named_complete_does_not_collide_with_download_marker(self):
        (self.root/'tmp/test.bin').write_bytes(self.data)
        tx={'mega_name':'complete','mega_folder':'/router-relay'}
        with contextlib.redirect_stdout(io.StringIO()):
            result=self.backend.transfer(self.source('asus','/tmp/test.bin'),'mega',tx)
        self.assertEqual(result.name,'complete')
        self.assertEqual((self.root/'mega-cloud'/result.path.lstrip('/')).read_bytes(),self.data)

    def test_empty_file_has_no_routeros_size_restriction(self):
        self.data=b'';self.md5=hashlib.md5(b'').hexdigest()
        (self.root/'tmp/test.bin').write_bytes(b'')
        with contextlib.redirect_stdout(io.StringIO()):
            result=self.backend.transfer(self.source('asus','/tmp/test.bin'),'mega',{})
        self.assertEqual(result.size,0)
        self.assertEqual((self.root/'mega-cloud'/result.path.lstrip('/')).read_bytes(),b'')

    def test_source_on_mega_is_inspected_on_next_router_without_google_token(self):
        remote=self.root/'mega-cloud/router-relay/test.bin';remote.parent.mkdir(parents=True)
        remote.write_bytes(self.data)
        self.backend.source_data['path']='/router-relay/test.bin'
        with contextlib.redirect_stdout(io.StringIO()):source=self.backend.inspect_source('mega','netcraze')
        self.assertEqual(source.md5,self.md5);self.assertEqual(source.size,len(self.data))
        self.assertEqual(source.path,'/router-relay/test.bin')
        self.assertEqual(len(self.ctx.tasks),1);self.assertEqual(self.ctx.tasks[0].c.kind,'netcraze')

    def test_different_existing_account_is_not_logged_out_or_replaced(self):
        (self.root/'mega-account').write_text('other@example.test')
        (self.root/'tmp/test.bin').write_bytes(self.data)
        with contextlib.redirect_stdout(io.StringIO()),self.assertRaisesRegex(scp.Error,'другому аккаунту'):
            self.backend.transfer(self.source('asus','/tmp/test.bin'),'mega',{})
        self.assertEqual((self.root/'mega-account').read_text(),'other@example.test')
        self.assertFalse((self.root/'mega-puts').exists())

    def test_changing_destination_after_failure_preserves_previous_cloud_copy(self):
        tx={'mega_remote':'/router-relay/old/test.bin','mega_upload':{'put_started':True},
            'mega_name':'test.bin','mega_folder':'/router-relay'}
        self.backend.edit_destination(self.source('asus','/tmp/test.bin'), 'mega',tx)
        self.assertNotIn('mega_remote',tx);self.assertNotIn('mega_upload',tx)
        self.assertTrue(any('/router-relay/old/test.bin' in m for m in self.ui.messages))


class Prerequisites(unittest.TestCase):
    def task(self,kind='asus'):
        task=Mock();task.c.kind=kind;task.jobs.active=None;return task

    def test_existing_megacmd_does_not_install_anything(self):
        task=self.task();mega.prepare(task);task.jobs.execute.assert_not_called()
        self.assertNotIn('HOME=', ' '.join(call.args[0] for call in task.c.run.call_args_list))

    def test_missing_client_installs_package_and_checks_again(self):
        task=self.task('netcraze');task.c.run.side_effect=[scp.Error('missing'),'','','']
        with contextlib.redirect_stdout(io.StringIO()):mega.prepare(task)
        command,label=task.jobs.execute.call_args.args
        self.assertIn('opkg install megacmd ca-bundle',command)
        self.assertTrue(task.jobs.execute.call_args.kwargs['progress'])
        self.assertEqual(task.c.run.call_count,4)

    def test_missing_entware_on_asus_bootstraps_before_megacmd(self):
        task=self.task();task.c.run.side_effect=[scp.Error('missing'),'','RS_OPKG','','']
        with contextlib.redirect_stdout(io.StringIO()):mega.prepare(task)
        self.assertEqual(task.jobs.execute.call_count,2)
        self.assertIn('armv7sf-k3.2/installer/generic.sh',task.jobs.execute.call_args_list[0].args[0])
        self.assertIn('opkg install megacmd ca-bundle',task.jobs.execute.call_args_list[1].args[0])

    def test_pending_install_cannot_start_another_job(self):
        task=self.task();task.jobs.active='/tmp/owned/job'
        with self.assertRaises(scp.Pending):mega.prepare(task)
        task.c.run.assert_not_called();task.jobs.execute.assert_not_called()

    def test_failed_install_does_not_continue_to_authentication(self):
        task=self.task('netcraze');task.c.run.side_effect=[scp.Error('missing'),'']
        task.jobs.execute.side_effect=scp.Error('No space left on device')
        with self.assertRaisesRegex(scp.Error,'No space'):mega.prepare(task)
        self.assertEqual(task.c.run.call_count,2)

    def test_exact_paths_reject_patterns_traversal_and_shell_characters(self):
        for path in ('/dir/*','/dir/../file','/dir//file','/dir/$HOME','/dir/file;touch x','relative'):
            with self.assertRaises(Problem):mega.remote_path(path)
        self.assertEqual(mega.remote_path('/router-relay/test.docx'),'/router-relay/test.docx')

    def test_mega_login_and_two_factor_are_visible_but_registered_as_secrets(self):
        ui=UI()
        with patch('builtins.input',side_effect=['lab@example.test','secret','123456']):
            account=ui.mega_credentials();code=ui.mega_code()
        self.assertEqual(account['email'],'lab@example.test');self.assertEqual(code,'123456')
        self.assertIn('secret',ui.secrets);self.assertIn('123456',ui.secrets)


if __name__=='__main__':unittest.main()
