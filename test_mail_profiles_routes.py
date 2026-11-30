import base64
import io
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from network_store import NetworkStore, StoreError
from relay_store import RelayStore
from wifi_scanner import AccessPoint
from relay_bridge import make_plan
from route_planner import RoutePlanner, inventory
from route_model import validate_gui_route, MailArtifact, same_gui_copy
from relay.model import Artifact, Problem
from mail_config import mail_path, mail_url, strong_etag
from storage_space import SpaceRequest, probe_space


def profile(**changes):
    value=dict(provider='mailru',name='Mail lab',username='student@mail.ru',app_password='fixture_app_password')
    value.update(changes);return value


class MailProfilesTests(unittest.TestCase):
    def setUp(self):
        self.temp=TemporaryDirectory();self.addCleanup(self.temp.cleanup);root=Path(self.temp.name)
        self.profiles=RelayStore(root/'profiles.json');self.networks=NetworkStore(root/'networks.json')
        self.mail=self.profiles.save_cloud(profile(access_token='discarded',owner='discarded'))
        self.ids={}
        for index,kind in enumerate(('asus','netcraze','microtick'),1):
            ident=f'10:00:00:00:00:0{index}';self.ids[kind]=ident
            self.networks.remember([AccessPoint(kind,ident,80,'6','WPA2','wlan0')])
            self.networks.save_credentials(ident,'wifi','admin','fixture')
            self.profiles.save_router(ident,dict(kind=kind,host='router',ssh_port=22,telnet_port=23))
        self.model=RoutePlanner(self.networks,self.profiles)

    def node(self,kind,path=''):
        if kind=='mailru':return dict(type='cloud',id=self.mail,path=path)
        if kind=='pc':return dict(type='pc',path=path)
        return dict(type='router',id=self.ids[kind],path=path)

    def test_credentials_reload_and_other_provider_fields_are_discarded(self):
        saved=RelayStore(self.profiles.path).cloud(self.mail)
        self.assertEqual(saved['username'],'student@mail.ru');self.assertEqual(saved['app_password'],'fixture_app_password')
        self.assertNotIn('access_token',saved);self.assertNotIn('owner',saved)
        self.assertNotIn('fixture_app_password',repr(inventory(self.networks,self.profiles)))

    def test_invalid_credentials_do_not_overwrite_profile(self):
        original=self.profiles.path.read_bytes()
        for changes in (dict(username='https://mail.ru'),dict(username='a:b@mail.ru'),dict(username='x\n@mail.ru'),
                        dict(app_password=''),dict(app_password='x\ny')):
            with self.subTest(changes=changes),self.assertRaises(StoreError):
                self.profiles.save_cloud(dict(self.profiles.cloud(self.mail),**changes))
            self.assertEqual(self.profiles.path.read_bytes(),original)

    def test_mail_source_candidates_only_supported_routers(self):
        self.model.choose(next(node for node in self.model.candidates()[0] if node['kind']=='mailru'))
        self.assertEqual({node['kind'] for node in self.model.candidates()[0]},{'asus','netcraze'})
        self.model.choose(next(node for node in self.model.candidates()[0] if node['kind']=='asus'))
        self.model.nodes[0]['path']='/папка/file.bin';self.model.autofill_targets()
        self.assertEqual(self.model.nodes[1]['path'],'/tmp/file.bin')

    def test_upload_download_and_middle_cloud_routes_build(self):
        for kinds in (('asus','mailru'),('mailru','netcraze'),('pc','asus','mailru'),
                      ('mailru','asus','pc'),('asus','mailru','netcraze')):
            plan=make_plan([self.node(kind) for kind in kinds],self.networks,self.profiles,require_source=False)
            self.assertEqual(plan.kinds,list(kinds));self.assertEqual(plan.mailru['username'],'student@mail.ru')
            self.assertNotIn('fixture_app_password',repr(plan))
        for kinds in (('pc','mailru'),('mailru','pc'),('microtick','mailru'),('mailru','gdrive'),('mailru','github')):
            with self.subTest(kinds=kinds),self.assertRaises(Problem):validate_gui_route(kinds)

    def test_target_autofill_normalizes_path_and_preserves_manual_changes(self):
        for kind in ('asus','mailru'):
            self.model.choose(next(node for node in self.model.candidates()[0] if node['kind']==kind))
        self.model.nodes[0]['path']='/tmp/payload.bin';self.model.autofill_targets()
        self.assertEqual(self.model.nodes[1]['path'],'/payload.bin')
        self.model.nodes[1].update(path='/manual.bin',_auto_path=False)
        self.model.nodes[0]['path']='/tmp/other.bin';self.model.autofill_targets()
        self.assertEqual(self.model.nodes[1]['path'],'/manual.bin')
        plan=self.model.resolve(require_source=True,allow_single=False)
        self.assertEqual(plan.nodes[1]['path'],'/manual.bin')

    def test_mail_profile_does_not_replace_selected_drive_profile(self):
        drive=self.profiles.save_cloud(dict(provider='gdrive',name='Drive',access_token='fixture_token',folder_id=''))
        plan=make_plan([dict(type='cloud',id=drive),self.node('asus'),self.node('mailru')],self.networks,self.profiles,require_source=False)
        self.assertEqual(plan.cloud['id'],drive);self.assertEqual(plan.mailru['id'],self.mail)

    def test_paths_are_encoded_under_fixed_endpoint_and_weak_etags_are_rejected(self):
        self.assertEqual(mail_path('файл name.bin'),'/файл name.bin')
        self.assertTrue(mail_url('/файл name.bin').startswith('https://webdav.cloud.mail.ru/%'))
        for path in ('/','//evil/file','/x/../a','/a\nb','/a\\b'):
            with self.subTest(path=path),self.assertRaises(Problem):mail_path(path)
        for etag in ('W/"weak"','bad','"x\r\nInjected:yes"'):
            with self.assertRaises(Problem):strong_etag(etag)

    def test_unknown_md5_source_requires_matching_receipt(self):
        source=MailArtifact('mailru','/file.bin','file.bin',1,'',etag='"version"')
        with self.assertRaises(Problem):same_gui_copy(source,Artifact('asus','/tmp/file.bin','file.bin',1,'0'*32))


class MailQuotaTests(unittest.TestCase):
    class Response(io.BytesIO):status=207
    def check(self,xml):
        opener=SimpleNamespace(open=lambda request,timeout:self.Response(xml))
        with patch('storage_space.build_opener',return_value=opener):
            return probe_space(SpaceRequest('mailru',profile()),threading.Event())

    def test_zero_and_numeric_webdav_quota_are_supported(self):
        for value in ('0','123456'):
            xml=f'<d:multistatus xmlns:d="DAV:"><d:response><d:propstat><d:prop><d:quota-available-bytes>{value}</d:quota-available-bytes></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>'.encode()
            self.assertEqual(self.check(xml),int(value))

    def test_missing_denied_and_unsafe_xml_quota_are_unavailable(self):
        for xml in (b'<d:multistatus xmlns:d="DAV:"/>',b'<!DOCTYPE bad><x/>',b'bad xml',
                    b'<d:multistatus xmlns:d="DAV:"><d:propstat><d:status>HTTP/1.1 404 No</d:status><d:prop><d:quota-available-bytes>123</d:quota-available-bytes></d:prop></d:propstat></d:multistatus>'):
            self.assertIsNone(self.check(xml))
