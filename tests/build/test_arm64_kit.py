# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Portable unit and boundary tests for tools/prepare-arm64-kit."""
import contextlib, copy, email.message, hashlib, io, os, platform, runpy, shutil
import socket, stat, struct, subprocess, sys, tempfile, tomllib, unittest, urllib.request, urllib.response
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
KIT = runpy.run_path(str(ROOT / 'tools/prepare-arm64-kit'))
APFS_VM = runpy.run_path(str(ROOT / 'image/apfs_vm.py'))
REAL_LINUX = sys.platform == 'linux'

ARM64_LOCK_TEXT = (ROOT / 'pins/arm64-apfs.lock.toml').read_text(encoding='utf-8')
TOOLS_LOCK_TEXT = (ROOT / 'pins/image-tools.lock.toml').read_text(encoding='utf-8')
ARM64_LOCK, TOOLS_LOCK = tomllib.loads(ARM64_LOCK_TEXT), tomllib.loads(TOOLS_LOCK_TEXT)

RELEASE = ARM64_LOCK['guest']['release']
PROGS_COMMIT, MOD_COMMIT = TOOLS_LOCK['apfsprogs']['commit'], TOOLS_LOCK['linux-apfs-rw']['commit']
EXPECTED_KIT_FILES = APFS_VM['ARM64_KIT_FILES']
EXPECTED_EXEC_FILES = frozenset((*APFS_VM['ARM64_GUEST_BINS'], 'qemu-system-aarch64', 'mkapfs', 'apfsck'))
EXPECTED_BINS = ('qemu-system-aarch64', 'busybox', 'tar', 'getfattr', 'setfattr')
EXPECTED_LIBS = ('ld-linux-aarch64.so.1', *APFS_VM['ARM64_GUEST_LIBS'])


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _elf64_arm64(tag):
    return b'\x7fELF\x02\x01' + bytes(12) + struct.pack('<H', 183) + bytes(44) + tag


def _arm64_image():
    return bytes(56) + b'ARMd' + bytes(4) + b'kernel-image'


def _zboot(payload, *, magic=b'MZ\x00\x00zimg', comp=b'zstd', offset=28, size=None):
    return magic + struct.pack('<II', offset, len(payload) if size is None else size) + bytes(8) + comp + payload


def _http_response(url, body=b'', *, code=200, msg='OK', headers=None):
    hdrs = email.message.Message()
    for key, value in (headers or {}).items():
        hdrs[key] = value
    resp = urllib.response.addinfourl(io.BytesIO(body), hdrs, url, code=code)
    resp.msg = msg
    return resp


class Arm64KitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(td.cleanup)
        tpl = Path(td.name).resolve()
        cls.repo, cls.offline, cls.fake_root = tpl / 'repo', tpl / 'offline', tpl / 'fake-root'
        for path in (cls.repo, cls.offline, cls.fake_root):
            path.mkdir()

        def copy_rel(rel):
            dst = cls.repo / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, dst)

        for rel in ('image/apfs_vm.py', 'tools/build-support/host_env.py', 'tools/build-support/arm64_cli.py'):
            copy_rel(rel)

        cls.cfg_bytes, cls.zboot_payload = b'CONFIG_ARM64=y\n', b'synthetic-zstd-payload'
        cls.kit_bytes = {
            'Image': _arm64_image(),
            'apfs.ko': _elf64_arm64(f'vermagic={RELEASE} SMP\x00'.encode('ascii')),
            **{n: _elf64_arm64(f'kit:{n}'.encode('ascii')) for n in EXPECTED_KIT_FILES - {'Image', 'apfs.ko'}},
        }

        arm64_text = ARM64_LOCK_TEXT.replace(ARM64_LOCK['guest']['config_sha256'], _sha(cls.cfg_bytes), 1)
        for name, data in cls.kit_bytes.items():
            arm64_text = arm64_text.replace(ARM64_LOCK['files'][name], _sha(data), 1)

        cls.deb_bytes, cls.deb_by_url = {}, {}
        deb_entries = [
            (ARM64_LOCK['guest'][k], ARM64_LOCK['guest_deb_urls'][k], ARM64_LOCK['guest'][f'{k}_sha256'])
            for k in ('image_deb', 'common_headers_deb', 'headers_deb')
        ] + [(e['url'].rsplit('/', 1)[-1], e['url'], e['sha256']) for e in ARM64_LOCK['debs'].values()]
        for fn, url, old_sha in deb_entries:
            data = f'deb:{fn}'.encode('ascii')
            cls.deb_bytes[fn] = cls.deb_by_url[url] = data
            (cls.offline / fn).write_bytes(data)
            arm64_text = arm64_text.replace(old_sha, _sha(data), 1)

        tools_text = TOOLS_LOCK_TEXT
        for name in ('apfsprogs', 'linux-apfs-rw'):
            pin = TOOLS_LOCK[name]
            data = f'tgz:{name}'.encode('ascii')
            (cls.offline / f'{name}-{pin["commit"][:8]}.tar.gz').write_bytes(data)
            tools_text = tools_text.replace(pin['archive_sha256'], _sha(data), 1)
            for rel_patch in pin.get('patches', []):
                copy_rel(f'image/{rel_patch}')

        (cls.repo / 'pins').mkdir(exist_ok=True)
        (cls.repo / 'pins/arm64-apfs.lock.toml').write_text(arm64_text, encoding='utf-8')
        (cls.repo / 'pins/image-tools.lock.toml').write_text(tools_text, encoding='utf-8')

        for rel_dir, names in (('usr/bin', EXPECTED_BINS), ('usr/lib/aarch64-linux-gnu', EXPECTED_LIBS)):
            (cls.fake_root / rel_dir).mkdir(parents=True, exist_ok=True)
            for name in names:
                (cls.fake_root / rel_dir / name).write_bytes(cls.kit_bytes[name])
        (cls.fake_root / 'boot').mkdir()
        (cls.fake_root / f'boot/vmlinuz-{RELEASE}').write_bytes(b'vmlinuz')
        hdr = cls.fake_root / f'usr/src/linux-headers-{RELEASE}'
        hdr.mkdir(parents=True)
        (hdr / 'Makefile').write_text('all:\n', encoding='ascii')
        (hdr / '.config').write_bytes(cls.cfg_bytes)

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.tmp, self.home = self.root / 'tmp', self.root / 'home'
        self.tmp.mkdir()
        self.home.mkdir()

        real_mkdtemp = tempfile.mkdtemp
        def safe_mkdtemp(*args, **kwargs):
            if kwargs.get('dir') == '/tmp':
                kwargs['dir'] = str(self.tmp)
            return real_mkdtemp(*args, **kwargs)

        for target, attr in (
            (urllib.request, 'urlopen'), (urllib.request.HTTPSHandler, 'https_open'),
            (urllib.request.HTTPHandler, 'http_open'), (socket, 'create_connection'),
            (subprocess, 'run'), (subprocess, 'check_output'), (subprocess, 'Popen'),
        ):
            self.enterContext(patch.object(target, attr, side_effect=AssertionError(f'unexpected real {attr}')))
        self.enterContext(patch.object(urllib.request, 'getproxies', return_value={}))
        self.enterContext(patch.object(tempfile, 'mkdtemp', side_effect=safe_mkdtemp))

        if not REAL_LINUX:
            real_run_path = runpy.run_path
            def patched_run_path(path_name, *args, **kwargs):
                ns = real_run_path(path_name, *args, **kwargs)
                if Path(path_name).name == 'arm64_cli.py':
                    ns['_rename_noreplace'] = os.rename
                return ns
            self.enterContext(patch.object(runpy, 'run_path', side_effect=patched_run_path))

    @contextlib.contextmanager
    def _host_env(self, *, plat='linux', arch='aarch64', uid=1000, gid=1000, euid=None, egid=None, missing=(), extra_env=None):
        env = {'PATH': '/usr/bin:/bin', 'HOME': str(self.home), 'TMPDIR': str(self.tmp), **(extra_env or {})}
        fake_which = lambda p: None if p in missing else (p if os.path.isabs(p) else f'/usr/bin/{p}')
        with contextlib.ExitStack() as stack:
            for ctx in (
                patch.object(sys, 'platform', plat),
                patch.object(platform, 'machine', return_value=arch),
                patch.object(os, 'getuid', return_value=uid),
                patch.object(os, 'getgid', return_value=gid),
                patch.object(os, 'geteuid', return_value=uid if euid is None else euid),
                patch.object(os, 'getegid', return_value=gid if egid is None else egid),
                patch.object(shutil, 'which', side_effect=fake_which),
                patch.dict(os.environ, env, clear=True),
            ):
                stack.enter_context(ctx)
            yield

    @contextlib.contextmanager
    def _patched_run(self, *, allow_git=False, http_handler=None, host=None, **runner_kw):
        fake_run, fake_co, calls, bwrap_calls = self._make_runner(allow_git=allow_git, **runner_kw)
        with contextlib.ExitStack() as stack:
            stack.enter_context(self._host_env(**(host or {})))
            if http_handler is not None:
                stack.enter_context(patch.object(urllib.request.HTTPSHandler, 'https_open', side_effect=http_handler))
                stack.enter_context(patch.object(urllib.request.HTTPHandler, 'http_open', side_effect=http_handler))
                stack.enter_context(patch.object(urllib.request, 'urlopen', side_effect=urllib.request.build_opener().open))
            stack.enter_context(patch.object(subprocess, 'run', side_effect=fake_run))
            stack.enter_context(patch.object(subprocess, 'check_output', side_effect=fake_co))
            yield calls, bwrap_calls

    def _make_runner(self, *, allow_git=True, zboot=None, cfg=None, ko_bytes=None, on_strip=None):
        calls, bwrap_calls = [], []
        zboot_blob = _zboot(self.zboot_payload) if zboot is None else zboot
        ko_blob = self.kit_bytes['apfs.ko'] if ko_bytes is None else ko_bytes

        def init_tree(tree):
            tree.mkdir(parents=True, exist_ok=True)
            if 'apfsprogs' in tree.name:
                for tool in ('mkapfs', 'apfsck'):
                    (tree / tool).mkdir(exist_ok=True)

        def fake_run(cmd, **kw):
            cmd = [str(c) for c in cmd]
            calls.append((cmd, kw.get('env')))
            prog = Path(cmd[0]).name

            if prog == 'dpkg-deb':
                root = Path(cmd[3])
                if not (root / 'boot').exists():
                    shutil.copytree(self.fake_root, root, dirs_exist_ok=True)
                    cfg_path = root / f'usr/src/linux-headers-{RELEASE}/.config'
                    if cfg is False:
                        cfg_path.unlink()
                    elif cfg is not None:
                        cfg_path.write_bytes(cfg)
            elif prog == 'objcopy':
                Path(cmd[2].split('=', 1)[1]).write_bytes(zboot_blob)
            elif prog == 'zstd':
                self.assertEqual(kw['input'], self.zboot_payload)
                kw['stdout'].write(self.kit_bytes['Image'])
            elif prog == 'tar':
                init_tree(Path(cmd[4]) / Path(cmd[2]).name.removesuffix('.tar.gz'))
            elif prog == 'git':
                if not allow_git:
                    raise AssertionError(f'unexpected git in offline mode: {cmd}')
                if cmd[1] == 'clone':
                    init_tree(Path(cmd[-1]))
            elif prog == 'patch':
                self.assertTrue(Path(cmd[-1]).is_file())
            elif prog == 'bwrap':
                sep = cmd.index('--')
                opts, inner = cmd[1:sep], cmd[sep + 1:]
                ro = {opts[i + 2]: opts[i + 1] for i, t in enumerate(opts) if t in ('--ro-bind', '--ro-bind-try')}
                rw = {opts[i + 2]: opts[i + 1] for i, t in enumerate(opts) if t in ('--bind', '--bind-try')}
                bwrap_calls.append((cmd, ro, rw, inner))
                m_arg = next(a[2:] for a in inner if a.startswith('M='))
                self.assertTrue(m_arg.startswith('/work/'), f'unmapped bwrap M={m_arg} with rw={rw}')
                (Path(rw['/work']) / m_arg.removeprefix('/work/') / 'apfs.ko').write_bytes(ko_blob)
            elif prog == 'make':
                if any(a.startswith('M=') for a in cmd):
                    raise AssertionError(f'unexpected direct module make outside bwrap: {cmd}')
                c_dir = Path(cmd[cmd.index('-C') + 1])
                self.assertIn(c_dir.name, ('mkapfs', 'apfsck'))
                (c_dir / c_dir.name).write_bytes(self.kit_bytes[c_dir.name])
            elif prog == 'strip':
                if on_strip is not None:
                    on_strip(cmd)
            else:
                raise AssertionError(f'unexpected command: {cmd}')
            return subprocess.CompletedProcess(cmd, 0)

        def fake_check_output(cmd, **kw):
            cmd = [str(c) for c in cmd]
            if not allow_git:
                raise AssertionError(f'unexpected check_output in offline mode: {cmd}')
            if Path(cmd[0]).name == 'git' and 'rev-parse' in cmd:
                return (PROGS_COMMIT if 'apfsprogs' in cmd[2] else MOD_COMMIT) + '\n'
            raise AssertionError(f'unexpected check_output: {cmd}')

        return fake_run, fake_check_output, calls, bwrap_calls

    def _assert_bwrap_module_build(self, calls, bwrap_calls):
        self.assertEqual(len(bwrap_calls), 1)
        cmd, ro, rw, inner = bwrap_calls[0]
        self.assertEqual((cmd[0], cmd[cmd.index('--cap-drop') + 1], set(rw)), ('/usr/bin/bwrap', 'ALL', {'/work'}))
        self.assertIn('--unshare-all', cmd)
        self.assertNotIn('/usr/src', rw)
        self.assertTrue(ro.get('/usr/src', '').endswith('/root/usr/src'))
        self.assertNotEqual(ro.get('/usr/src'), '/usr/src')
        for src in (*ro.values(), *rw.values()):
            src_path = Path(src)
            for forbidden in (ROOT, self.repo, self.offline, self.home):
                self.assertFalse(src_path == forbidden or src_path.is_relative_to(forbidden))
        self.assertEqual(inner[0], 'make')
        for tok in (f'/usr/src/linux-headers-{RELEASE}', f'M=/work/linux-apfs-rw-{MOD_COMMIT[:8]}', 'modules'):
            self.assertIn(tok, inner)

        progs = [Path(c[0]).name for c, _ in calls]
        bwrap_idx = progs.index('bwrap')
        make_idx = [i for i, p in enumerate(progs) if p == 'make']
        strip_idx = [i for i, p in enumerate(progs) if p == 'strip']
        self.assertEqual((progs.count('bwrap'), len(make_idx), len(strip_idx)), (1, 2, 1))
        self.assertLess(max(make_idx), bwrap_idx)
        self.assertLess(bwrap_idx, strip_idx[0])

    def _assert_kit_dir(self, out):
        self.assertEqual(stat.S_IMODE(os.lstat(out).st_mode), 0o700)
        self.assertEqual({p.name for p in out.iterdir()}, EXPECTED_KIT_FILES)
        for name, data in self.kit_bytes.items():
            st = os.lstat(out / name)
            self.assertFalse(stat.S_ISLNK(st.st_mode))
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o500 if name in EXPECTED_EXEC_FILES else 0o400)
            self.assertEqual((out / name).read_bytes(), data)
        self.assertEqual(list(self.tmp.iterdir()), [])

    def _write_stage(self, stage):
        stage.mkdir(mode=0o700)
        os.chmod(stage, 0o700)
        for name, data in self.kit_bytes.items():
            (stage / name).write_bytes(data)
            os.chmod(stage / name, 0o500 if name in EXPECTED_EXEC_FILES else 0o400)

    def test_real_pins_and_kernel_keys(self):
        pins = KIT['load_deb_pins'](ARM64_LOCK)
        by_name = {p['filename']: p for p in pins}
        self.assertEqual((len(pins), len(by_name)), (11, 11))
        for key in ('image_deb', 'common_headers_deb', 'headers_deb'):
            fn = ARM64_LOCK['guest'][key]
            self.assertEqual(by_name[fn], {
                'filename': fn, 'url': ARM64_LOCK['guest_deb_urls'][key], 'sha256': ARM64_LOCK['guest'][f'{key}_sha256'],
            })
            self.assertIn(RELEASE.rsplit('-', 1)[0] if key == 'common_headers_deb' else RELEASE, fn)
        for entry in ARM64_LOCK['debs'].values():
            fn = entry['url'].rsplit('/', 1)[-1]
            self.assertEqual(by_name[fn], {'filename': fn, 'url': entry['url'], 'sha256': entry['sha256']})

        for mutate in (
            lambda d: d['guest_deb_urls'].__setitem__('image_deb', 'https://evil.invalid/' + d['guest']['image_deb']),
            lambda d: d['guest_deb_urls'].__setitem__('image_deb', 'http://archive.ubuntu.com/ubuntu/' + d['guest']['image_deb']),
            lambda d: d['guest_deb_urls'].__setitem__('image_deb', 'https://archive.ubuntu.com/other/' + d['guest']['image_deb']),
            lambda d: d['guest_deb_urls'].__setitem__('headers_deb', KIT['DEB_ORIGIN'] + 'wrong.deb'),
            lambda d: d['debs'].pop('tar'),
        ):
            bad = copy.deepcopy(ARM64_LOCK)
            mutate(bad)
            with self.assertRaises(ValueError):
                KIT['load_deb_pins'](bad)

    def test_online_offline_and_ambient_isolation(self):
        poison = {
            'APFS_PREBUILT_DIR': str(self.root / 'bad-pre'), 'APFS_GUEST_ROOT': str(self.root / 'bad-g'),
            'APFSPROGS_ARCHIVE': str(self.root / 'bad-p.tgz'), 'LINUX_APFS_RW_ARCHIVE': str(self.root / 'bad-m.tgz'),
            'LD_PRELOAD': '/evil.so', 'CFLAGS': '-DPOISON',
        }
        fetched = []
        def fake_transport(req):
            fetched.append(req.full_url)
            return _http_response(req.full_url, self.deb_by_url[req.full_url])

        for mode, out, off_arg, run_kw in (
            ('online', self.root / 'kit-online', None, dict(allow_git=True, http_handler=fake_transport)),
            ('offline', self.root / 'kit-offline', str(self.offline), dict(allow_git=False)),
        ):
            with self._patched_run(host={'extra_env': poison}, **run_kw) as (calls, bwrap_calls):
                self.assertEqual(KIT['prepare_kit'](str(out), off_arg, repo=self.repo), out)
                self.assertEqual({k: os.environ.get(k) for k in poison}, poison)
            progs = [Path(c[0]).name for c, _ in calls]
            self.assertEqual(('git' in progs, 'patch' in progs), (mode == 'online', True))
            self.assertTrue(all(set(env).isdisjoint(poison) for _, env in calls if env is not None))
            self._assert_bwrap_module_build(calls, bwrap_calls)
            self._assert_kit_dir(out)
        self.assertEqual((len(fetched), set(fetched)), (11, set(self.deb_by_url)))

    def test_bad_online_digest_rejected_before_any_tool(self):
        bad_url = next(iter(self.deb_by_url))
        bad_fn = bad_url.rsplit('/', 1)[-1]
        def fail_net(req):
            if req.full_url == bad_url:
                raise OSError('network unreachable')
            return _http_response(req.full_url, self.deb_by_url[req.full_url])
        corrupt = lambda req: _http_response(
            req.full_url, b'corrupted-online-deb' if req.full_url == bad_url else self.deb_by_url[req.full_url],
        )
        for label, handler, cause in (
            ('corrupt', corrupt, f'Wrong {bad_fn} digest.'),
            ('network-error', fail_net, 'network unreachable'),
        ):
            with self.subTest(case=label):
                out = self.root / f'kit-bad-online-{label}'
                with self._patched_run(allow_git=True, http_handler=handler) as (calls, _), self.assertRaises(RuntimeError) as ctx:
                    KIT['prepare_kit'](str(out), repo=self.repo)
                msg = str(ctx.exception)
                for expected in (bad_fn, cause, '--offline'):
                    self.assertIn(expected, msg)
                for forbidden in ('no-cache', 'Supply the pinned input at', str(self.tmp)):
                    self.assertNotIn(forbidden, msg)
                self.assertEqual((calls, os.path.lexists(out), list(self.tmp.iterdir())), ([], False, []))

    def test_online_redirect_policy(self):
        u0 = next(iter(self.deb_by_url))
        u0_fn = u0.rsplit('/', 1)[-1]
        rel_resolved = u0.rsplit('/', 1)[0] + '/rel-hop.deb'
        abs_hop = KIT['DEB_ORIGIN'] + 'pool/redirect-hop.deb'

        # Allowed same-origin HTTPS chain: relative redirect -> absolute /ubuntu/ redirect -> 200.
        seen = []
        def allowed_transport(req):
            url = req.full_url
            seen.append(url)
            if url == u0:
                return _http_response(url, code=302, msg='Found', headers={'Location': 'rel-hop.deb'})
            if url == rel_resolved:
                return _http_response(url, code=301, msg='Moved Permanently', headers={'Location': abs_hop})
            if url == abs_hop:
                return _http_response(url, self.deb_by_url[u0])
            return _http_response(url, self.deb_by_url[url])

        ok_out = self.root / 'kit-redirect-ok'
        with self._patched_run(allow_git=True, http_handler=allowed_transport) as (calls, bwrap_calls):
            self.assertEqual(KIT['prepare_kit'](str(ok_out), repo=self.repo), ok_out)
        self.assertEqual(seen[:3], [u0, rel_resolved, abs_hop])
        self.assertEqual(len(seen), 13)
        self._assert_bwrap_module_build(calls, bwrap_calls)
        self._assert_kit_dir(ok_out)

        # Disallowed redirects must fail before contacting the blocked target (including after allowed hops
        # or when a disallowed hop would bounce back to DEB_ORIGIN).
        http_u = 'http://archive.ubuntu.com/ubuntu/pool/http.deb'
        evil_u = 'https://evil.invalid/ubuntu/pool/evil.deb'
        other_u = 'https://archive.ubuntu.com/other/outside.deb'
        cases = (
            ('http-downgrade', {u0: http_u}, [u0], http_u),
            ('foreign-host', {u0: evil_u}, [u0], evil_u),
            ('outside-path', {u0: other_u}, [u0], other_u),
            ('relative-escape', {u0: '../../../../../other/outside.deb'}, [u0], other_u),
            ('chain-http', {u0: abs_hop, abs_hop: http_u}, [u0, abs_hop], http_u),
            ('chain-foreign', {u0: abs_hop, abs_hop: evil_u}, [u0, abs_hop], evil_u),
            ('bounce-back', {u0: evil_u, evil_u: abs_hop}, [u0], evil_u),
        )
        for label, redirects, expected_urls, blocked_url in cases:
            with self.subTest(redirect=label):
                requested, responses, out = [], [], self.root / f'kit-redir-{label}'
                def reject_transport(req, _r=redirects, _log=requested, _resps=responses):
                    url = req.full_url
                    _log.append(url)
                    if url in _r:
                        resp = _http_response(url, code=302, msg='Found', headers={'Location': _r[url]})
                    else:
                        resp = _http_response(url, self.deb_by_url.get(url, self.deb_by_url[u0]))
                    _resps.append(resp)
                    return resp
                with self._patched_run(allow_git=True, http_handler=reject_transport) as (calls, _):
                    try:
                        KIT['prepare_kit'](str(out), repo=self.repo)
                    except RuntimeError as exc:
                        msg = str(exc)
                    else:
                        self.fail(f'redirect {label} was not rejected; requested={requested}')
                self.assertEqual(requested, expected_urls)
                self.assertTrue(responses and all(r.closed for r in responses))
                for expected in (u0_fn, blocked_url, '--offline'):
                    self.assertIn(expected, msg)
                self.assertEqual((calls, os.path.lexists(out), list(self.tmp.iterdir())), ([], False, []))

    def test_offline_missing_and_corrupt_inputs_rejected(self):
        deb_fn = next(iter(self.deb_bytes))
        for label, fn, mutate in (
            ('missing-deb', deb_fn, lambda p, _: p.unlink()),
            ('corrupt-deb', deb_fn, lambda p, _: p.write_bytes(b'corrupted')),
            ('symlink-deb', deb_fn, lambda p, orig: (p.unlink(), p.symlink_to(orig))),
            ('missing-progs', f'apfsprogs-{PROGS_COMMIT[:8]}.tar.gz', lambda p, _: p.unlink()),
            ('corrupt-mod', f'linux-apfs-rw-{MOD_COMMIT[:8]}.tar.gz', lambda p, _: p.write_bytes(b'corrupted')),
        ):
            with self.subTest(case=label):
                off, out = self.root / f'off-{label}', self.root / f'out-{label}'
                shutil.copytree(self.offline, off)
                mutate(off / fn, self.offline / fn)
                with self._patched_run(), self.assertRaises(RuntimeError):
                    KIT['prepare_kit'](str(out), str(off), repo=self.repo)
                self.assertEqual((os.path.lexists(out), list(self.tmp.iterdir())), (False, []))

    def test_bad_built_apfs_ko_digest_fails_before_publish(self):
        parent = self.root / 'bad-ko-parent'
        parent.mkdir()
        out = parent / 'kit-bad-ko'
        with self._patched_run(ko_bytes=self.kit_bytes['apfs.ko'] + b'corrupt'), self.assertRaisesRegex(RuntimeError, 'digest mismatch'):
            KIT['prepare_kit'](str(out), str(self.offline), repo=self.repo)
        self.assertEqual((os.path.lexists(out), list(parent.iterdir()), list(self.tmp.iterdir())), (False, [], []))

    def test_resolve_under_root_symlinks(self):
        unpack = self.root / 'unpack-root'
        lib_dir = unpack / 'usr/lib/aarch64-linux-gnu'
        lib_dir.mkdir(parents=True)
        real_lib = lib_dir / 'libacl.so.1.1.2302'
        real_lib.write_bytes(b'elf-lib')
        (lib_dir / 'libacl.so.1').symlink_to('libacl.so.1.1.2302')
        self.assertEqual(KIT['resolve_under_root'](unpack, 'usr/lib/aarch64-linux-gnu/libacl.so.1'), real_lib.resolve())

        outside = self.root / 'outside.so'
        outside.write_bytes(b'outside')
        for name, target in (('escape.so', os.path.relpath(outside, lib_dir)), ('abs.so', outside)):
            (lib_dir / name).symlink_to(target)
            with self.assertRaises(RuntimeError):
                KIT['resolve_under_root'](unpack, f'usr/lib/aarch64-linux-gnu/{name}')

    def test_verify_stage_real_arm64_tools(self):
        apfs_vm = runpy.run_path(str(self.repo / 'image/apfs_vm.py'))
        valid = self.root / 'stage-valid'
        self._write_stage(valid)
        KIT['verify_stage'](valid, apfs_vm, self.root / 'vscratch')

        def corrupt_busybox(s):
            (s / 'busybox').unlink()
            (s / 'busybox').write_bytes(self.kit_bytes['busybox'] + b'!')
            os.chmod(s / 'busybox', 0o500)

        for label, mutate, regex in (
            ('digest', corrupt_busybox, 'digest mismatch'),
            ('extra', lambda s: (s / 'extra').write_bytes(b'x'), 'inventory'),
            ('symlink', lambda s: ((s / 'tar').unlink(), (s / 'tar').symlink_to(s / 'busybox')), 'symlink'),
            ('file-mode', lambda s: os.chmod(s / 'Image', 0o600), 'mode'),
            ('dir-mode', lambda s: os.chmod(s, 0o755), '0700'),
        ):
            with self.subTest(stage=label):
                stage = self.root / f'stage-{label}'
                self._write_stage(stage)
                mutate(stage)
                with self.assertRaisesRegex(RuntimeError, regex):
                    KIT['verify_stage'](stage, apfs_vm, self.root / f'vscratch-{label}')

    def test_failure_cleanup_and_no_clobber(self):
        out_dir = self.root / 'publish-parent'
        out_dir.mkdir()
        def fail_strip(cmd):
            raise subprocess.CalledProcessError(1, cmd)

        with self._patched_run(on_strip=fail_strip), self.assertRaises(subprocess.CalledProcessError):
            KIT['prepare_kit'](str(out_dir / 'kit-fail'), str(self.offline), repo=self.repo)
        self.assertEqual((list(out_dir.iterdir()), list(self.tmp.iterdir())), ([], []))

        existing, dangling = out_dir / 'existing', out_dir / 'dangling'
        existing.mkdir()
        (existing / 'keep').write_bytes(b'keep')
        dangling.symlink_to(out_dir / 'missing-target')
        for bad in (existing, dangling, self.repo / 'in-repo', self.offline / 'in-off'):
            with self._host_env(), self.assertRaises(ValueError):
                KIT['prepare_kit'](str(bad), str(self.offline), repo=self.repo)
        self.assertEqual(((existing / 'keep').read_bytes(), os.path.islink(dangling)), (b'keep', True))

        if REAL_LINUX:
            race_out, ino = out_dir / 'race-empty', []
            def create_race_dir(_cmd):
                race_out.mkdir()
                ino.append(race_out.stat().st_ino)
            with self._patched_run(on_strip=create_race_dir), self.assertRaisesRegex(RuntimeError, 'clobber'):
                KIT['prepare_kit'](str(race_out), str(self.offline), repo=self.repo)
            self.assertEqual((race_out.stat().st_ino, list(race_out.iterdir()), list(self.tmp.iterdir())), (ino[0], [], []))
            self.assertEqual(sorted(p.name for p in out_dir.iterdir()), ['dangling', 'existing', 'race-empty'])

    def test_host_validation_zboot_and_config_mismatch(self):
        for label, kw, off in (
            ('darwin', dict(plat='darwin'), True), ('x86', dict(arch='x86_64'), True),
            ('uid0', dict(uid=0), True), ('gid0', dict(gid=0), True),
            ('setuid', dict(uid=1000, euid=0), True), ('no-abs-bwrap', dict(missing={'/usr/bin/bwrap'}), True),
            ('no-dpkg', dict(missing={'dpkg-deb'}), True), ('no-git-online', dict(missing={'git'}), False),
        ):
            with self.subTest(host=label), self._host_env(**kw), self.assertRaises(ValueError):
                KIT['validate_host'](off)
        with self._host_env(missing={'git', 'bwrap'}):
            KIT['validate_host'](True)

        for label, kw in (
            ('short-zboot', dict(zboot=b'MZ\x00\x00zimg')),
            ('bad-magic', dict(zboot=_zboot(self.zboot_payload, magic=b'NOTZBOOT'))),
            ('bad-comp', dict(zboot=_zboot(self.zboot_payload, comp=b'gzip'))),
            ('bad-offset', dict(zboot=_zboot(self.zboot_payload, offset=0))),
            ('bad-size', dict(zboot=_zboot(self.zboot_payload, size=0))),
            ('bad-bounds', dict(zboot=_zboot(self.zboot_payload, size=len(self.zboot_payload) + 10))),
            ('bad-config', dict(cfg=b'CONFIG_ARM64=n\n')), ('missing-config', dict(cfg=False)),
        ):
            with self.subTest(extract=label):
                out = self.root / f'bad-{label}'
                with self._patched_run(**kw), self.assertRaises(RuntimeError):
                    KIT['prepare_kit'](str(out), str(self.offline), repo=self.repo)
                self.assertEqual((os.path.lexists(out), list(self.tmp.iterdir())), (False, []))


if __name__ == '__main__':
    unittest.main()
