#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as state_store from 'state_store';
import * as cb from 'config_builder';
import * as cm from 'core_manager';

let passed = 0;

function check(cond, msg) {
	if (!cond) {
		warn(sprintf('FAIL: %s\n', msg));
		exit(1);
	}
	passed++;
}

let repo_root = getenv('NIMBUS_REPO_ROOT') || '/work';
let rel_fixture_raw = fs.readfile(repo_root + '/tests/fixtures/github_release.json');
check(type(rel_fixture_raw) == 'string' && length(rel_fixture_raw) > 0, 'read tests/fixtures/github_release.json');

let tmp_root = getenv('TMPDIR') || '/tmp';
let work_dir = sprintf('%s/core_test_%d', tmp_root, time());
check(common.ensure_dir(work_dir, 0755), 'create work_dir');

// 1. OpenWrt architecture mapping (including ARMv7 musleabihf vs musleabi detection via /lib/ld-musl-*.so.1)
let lib_hf = work_dir + '/lib_hf';
let lib_sf = work_dir + '/lib_sf';
check(common.ensure_dir(lib_hf, 0755) && common.ensure_dir(lib_sf, 0755), 'create mock lib dirs');
check(common.atomic_write(lib_hf + '/ld-musl-armhf.so.1', '', 0755), 'create mock ld-musl-armhf.so.1');
check(common.atomic_write(lib_sf + '/ld-musl-arm.so.1', '', 0755), 'create mock ld-musl-arm.so.1');

let arch_cases = [
	{ arch: 'x86_64', target: 'amd64', suffix: 'linux-amd64-musl.tar.gz' },
	{ arch: 'i386_pentium4', target: '386', suffix: 'linux-386-musl.tar.gz' },
	{ arch: 'aarch64_cortex-a53', target: 'arm64', suffix: 'linux-arm64-musl.tar.gz' },
	{ arch: 'arm_cortex-a7_neon-vfpv4', lib_dir: lib_hf, target: 'armv7', abi: 'musleabihf', suffix: 'linux-armv7-musl.tar.gz' },
	{ arch: 'arm_cortex-a7', lib_dir: lib_sf, target: 'armv7', abi: 'musleabi', suffix: 'linux-armv7.tar.gz' },
	{ arch: 'arm_arm1176jzf-s_vfp', lib_dir: lib_hf, target: 'armv6', abi: 'musleabihf', suffix: 'linux-armv6-musl.tar.gz' },
	{ arch: 'arm_arm926ej-s', lib_dir: lib_sf, target: 'armv5', abi: 'musleabi', suffix: 'linux-armv5.tar.gz' },
	{ arch: 'mipsel_24kc', target: 'mipsle-softfloat', suffix: 'linux-mipsle-softfloat-musl.tar.gz' },
	{ arch: 'mips_24kc', target: 'mips-softfloat', suffix: 'linux-mips-softfloat-musl.tar.gz' },
	{ arch: 'mips64el_octeon', target: 'mips64le', suffix: 'linux-mips64le-musl.tar.gz' },
	{ arch: 'mips64_octeon', target: 'mips64', suffix: 'linux-mips64-musl.tar.gz' },
	{ arch: 'riscv64_riscv64', target: 'riscv64', suffix: 'linux-riscv64-musl.tar.gz' },
	{ arch: 'loongarch64_generic', target: 'loong64', suffix: 'linux-loong64-musl.tar.gz' }
];

for (let tc in arch_cases) {
	let det = cm.detect_arch({
		openwrt_arch: tc.arch,
		lib_dir: tc.lib_dir
	});
	check(det.ok === true && det.target == tc.target && det.preferred_suffix == tc.suffix,
		sprintf('detect_arch maps %s -> target=%s suffix=%s', tc.arch, tc.target, tc.suffix));
	if (tc.abi) {
		check(det.abi == tc.abi, sprintf('detect_arch detects ABI %s for %s', tc.abi, tc.arch));
	}
}

// Also test reading DISTRIB_ARCH from mock /etc/openwrt_release file
let mock_rel_file = work_dir + '/openwrt_release';
check(common.atomic_write(mock_rel_file, "DISTRIB_ID='OpenWrt'\nDISTRIB_ARCH='aarch64_generic'\n", 0644),
	'write mock openwrt_release');
let det_from_file = cm.detect_arch({ openwrt_release_path: mock_rel_file });
check(det_from_file.ok === true && det_from_file.target == 'arm64' &&
	det_from_file.preferred_suffix == 'linux-arm64-musl.tar.gz',
	'detect_arch parses DISTRIB_ARCH from openwrt_release file');

// 2. GitHub Release JSON parsing, ARMv7 hf vs softfloat asset selection, mirror_prefix, and Sha256Sums parsing
let rel_arm64 = cm.parse_release_info(rel_fixture_raw, det_from_file, {
	mirror_prefix: 'https://mirror.example.com/'
});
check(rel_arm64.ok === true &&
	rel_arm64.latest_version == '1.14.4' &&
	rel_arm64.asset.name == 'sing-box-1.14.4-linux-arm64-musl.tar.gz' &&
	rel_arm64.asset.digest == 'sha256:b95e25f921dc5e17a4cf13327243d1177642c7e35425bf5372862c477c359f56' &&
	index(rel_arm64.asset.download_url, 'https://mirror.example.com/https://github.com/') == 0 &&
	rel_arm64.checksum_asset.name == 'Sha256Sums',
	'parse_release_info selects arm64-musl asset, digest, Sha256Sums, and prepends mirror_prefix');

let rel_armv7_hf = cm.parse_release_info(rel_fixture_raw, cm.detect_arch({ openwrt_arch: 'arm_cortex-a7', lib_dir: lib_hf }));
check(rel_armv7_hf.ok === true && rel_armv7_hf.asset.name == 'sing-box-1.14.4-linux-armv7-musl.tar.gz',
	'ARMv7 hard-float (musleabihf) selects linux-armv7-musl.tar.gz');

let rel_armv7_sf = cm.parse_release_info(rel_fixture_raw, cm.detect_arch({ openwrt_arch: 'arm_cortex-a7', lib_dir: lib_sf }));
check(rel_armv7_sf.ok === true && rel_armv7_sf.asset.name == 'sing-box-1.14.4-linux-armv7.tar.gz',
	'ARMv7 soft-float (musleabi) selects pure Go static linux-armv7.tar.gz');

// 3. Three-stage exact disk space checks (pre-download, pre-extract ISIZE, post-extract; 3 MiB reserve)
let sp_fail_tmp = cm.check_pre_download_space(16 * 1024 * 1024, '/etc/nimbus/bin/sing-box', {
	tmp_free_bytes: 18 * 1024 * 1024,
	target_free_bytes: 100 * 1024 * 1024,
	same_fs: false
});
check(sp_fail_tmp.ok === false && sp_fail_tmp.code == common.ERR_DISK_SPACE && index(sp_fail_tmp.error, 'MiB') >= 0,
	'pre-download space check fails with E_DISK_SPACE (MiB) when /tmp < size + 3 MiB');

let sp_fail_target = cm.check_pre_download_space(16 * 1024 * 1024, '/etc/nimbus/bin/sing-box', {
	tmp_free_bytes: 100 * 1024 * 1024,
	target_free_bytes: 18 * 1024 * 1024,
	same_fs: false
});
check(sp_fail_target.ok === false && sp_fail_target.code == common.ERR_DISK_SPACE && index(sp_fail_target.error, 'MiB') >= 0,
	'pre-download space check fails with E_DISK_SPACE (MiB) when target dir < size + 3 MiB');

let sp_same_fs_ok = cm.check_pre_download_space(16 * 1024 * 1024, '/etc/nimbus/bin/sing-box', {
	tmp_free_bytes: 20 * 1024 * 1024,
	target_free_bytes: 20 * 1024 * 1024,
	same_fs: true
});
check(sp_same_fs_ok.ok === true,
	'pre-download same_fs check passes when shared space >= size + 3 MiB');

let sp_pre_ext_fail = cm.check_pre_extract_space(45 * 1024 * 1024, '/etc/nimbus/bin/sing-box', {
	tmp_free_bytes: 47 * 1024 * 1024,
	target_free_bytes: 100 * 1024 * 1024,
	same_fs: false
});
check(sp_pre_ext_fail.ok === false && sp_pre_ext_fail.code == common.ERR_DISK_SPACE && index(sp_pre_ext_fail.error, 'MiB') >= 0,
	'pre-extract space check fails with E_DISK_SPACE when /tmp < ISIZE + 3 MiB');

let sp_pre_ext_target_fail = cm.check_pre_extract_space(45 * 1024 * 1024, '/etc/nimbus/bin/sing-box', {
	tmp_free_bytes: 100 * 1024 * 1024,
	target_free_bytes: 47 * 1024 * 1024,
	same_fs: false
});
check(sp_pre_ext_target_fail.ok === false && sp_pre_ext_target_fail.code == common.ERR_DISK_SPACE,
	'pre-extract space check fails with E_DISK_SPACE when target dir < ISIZE + 3 MiB');

let sp_fail_post = cm.check_post_extract_space(25 * 1024 * 1024, '/etc/nimbus/bin/sing-box', {
	target_free_bytes: 27 * 1024 * 1024,
	same_fs: false
});
check(sp_fail_post.ok === false && sp_fail_post.code == common.ERR_DISK_SPACE && index(sp_fail_post.error, 'MiB') >= 0,
	'post-extract cross-fs check fails with E_DISK_SPACE when target free < bin_size + 3 MiB');

let sp_ok_post_same_fs = cm.check_post_extract_space(25 * 1024 * 1024, '/etc/nimbus/bin/sing-box', {
	target_free_bytes: 4 * 1024 * 1024,
	same_fs: true
});
check(sp_ok_post_same_fs.ok === true,
	'post-extract same_fs check only requires 3 MiB reserve for zero-copy atomic rename');

let sp_fail_post_same_fs = cm.check_post_extract_space(25 * 1024 * 1024, '/etc/nimbus/bin/sing-box', {
	target_free_bytes: 2 * 1024 * 1024,
	same_fs: true
});
check(sp_fail_post_same_fs.ok === false && sp_fail_post_same_fs.code == common.ERR_DISK_SPACE,
	'post-extract same_fs check fails when target free < 3 MiB reserve');

// 4. Package a real .tar.gz archive with an executable sing-box binary and test github + upload installations
let pkg_build_dir = work_dir + '/pkg_build/sing-box-1.14.4-linux-arm64-musl';
check(common.ensure_dir(pkg_build_dir, 0755), 'create pkg_build_dir');
let mock_sb_script =
	'#!/bin/sh\n' +
	'if [ "$1" = "version" ]; then\n' +
	'\tprintf "sing-box version 1.14.4\\n"\n' +
	'\texit 0\n' +
	'fi\n' +
	'exit 0\n';
check(common.atomic_write(pkg_build_dir + '/sing-box', mock_sb_script, 0755), 'create executable sing-box in pkg_build_dir');

let built_tgz = work_dir + '/sing-box-1.14.4-linux-arm64-musl.tar.gz';
check(system([ '/bin/tar', '-czf', built_tgz, '-C', work_dir + '/pkg_build', 'sing-box-1.14.4-linux-arm64-musl' ]) == 0,
	'build test sing-box tar.gz archive');
let tgz_isize = cm.read_gzip_isize(built_tgz);
check(type(tgz_isize) == 'int' && tgz_isize > fs.stat(built_tgz).size,
	'read_gzip_isize reads exact positive uncompressed tar size from gzip trailer');
let bad_gz = work_dir + '/bad.tar.gz';
fs.writefile(bad_gz, '\x1f\x8b\x08\x00');
check(cm.read_gzip_isize(bad_gz) == null,
	'read_gzip_isize returns null on truncated gzip archive');
let plain_file = work_dir + '/not_gzip.bin';
fs.writefile(plain_file, 'PLAIN_TEXT_NOT_GZIP_0123456789');
check(cm.read_gzip_isize(plain_file) == null,
	'read_gzip_isize rejects non-gzip file via magic header check');
let built_sha256 = common.sha256_file(built_tgz);
check(type(built_sha256) == 'string' && length(built_sha256) == 64, 'compute SHA256 of test tar.gz');

let sha256sums_content = sprintf(
	'0000000000000000000000000000000000000000000000000000000000000000  other-file.tar.gz\n' +
	'%s  sing-box-1.14.4-linux-arm64-musl.tar.gz\n',
	built_sha256
);
check(cm.parse_sha256sums(sha256sums_content, 'sing-box-1.14.4-linux-arm64-musl.tar.gz') == built_sha256,
	'parse_sha256sums extracts matching 64-char SHA256 from Sha256Sums content');

let target_bin = work_dir + '/etc_nimbus_bin/sing-box';
let task_file = work_dir + '/core_task.json';
let state_file = work_dir + '/state.json';
let dl_work_dir = work_dir + '/core_dl';
check(state_store.write({ state: 'running', warnings: [], last_error: null }, state_file), 'seed running state');

// 4a. Test SHA256 mismatch aborts installation without creating target_bin
let bad_sha_res = cm.install_core({
	source: 'github',
	channel: 'stable',
	bin_path: target_bin,
	work_dir: dl_work_dir,
	task_file: task_file,
	state_file: state_file,
	download_url: 'https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-arm64-musl.tar.gz',
	asset_name: 'sing-box-1.14.4-linux-arm64-musl.tar.gz',
	digest: 'sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024,
	fetcher: (url, out_path) => {
		system([ '/bin/cp', '-f', built_tgz, out_path ]);
		return { ok: true, rc: 0 };
	}
});
check(bad_sha_res.ok === false && bad_sha_res.code == common.ERR_VALIDATE_FAILED,
	'install_core aborts on SHA256 checksum mismatch');
check(fs.stat(target_bin) == null && fs.stat(dl_work_dir) == null,
	'target_bin is not written and work_dir is cleaned up on SHA256 mismatch');
check(cm.get_task_status({ task_file: task_file }).state == 'failed',
	'core_task.json records state=failed on SHA256 mismatch');

// 4a-2. Stage-1 pre-download asset_size check fails fast with E_DISK_SPACE before invoking fetcher
let pre_dl_fetched = false;
let pre_dl_space_res = cm.install_core({
	source: 'github',
	channel: 'stable',
	bin_path: target_bin,
	work_dir: dl_work_dir,
	task_file: task_file,
	state_file: state_file,
	download_url: 'https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-arm64-musl.tar.gz',
	asset_name: 'sing-box-1.14.4-linux-arm64-musl.tar.gz',
	asset_size: 20 * 1024 * 1024,
	tmp_free_bytes: 21 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024,
	same_fs: false,
	fetcher: (url, out_path) => {
		pre_dl_fetched = true;
		return { ok: true, rc: 0 };
	}
});
check(pre_dl_space_res.ok === false && pre_dl_space_res.code == common.ERR_DISK_SPACE && pre_dl_fetched === false,
	'install_core fails fast with E_DISK_SPACE at stage 1 before downloading when asset_size + 3 MiB exceeds free space');

// 4a-3. Stage-2 corrupt gzip and insufficient ISIZE + 3 MiB fail fast before extraction and clean up work_dir
let bad_gz_sha = common.sha256_file(bad_gz);
let corrupt_gz_res = cm.install_core({
	source: 'github',
	channel: 'stable',
	bin_path: target_bin,
	work_dir: dl_work_dir,
	task_file: task_file,
	state_file: state_file,
	download_url: 'https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-arm64-musl.tar.gz',
	asset_name: 'sing-box-1.14.4-linux-arm64-musl.tar.gz',
	digest: 'sha256:' + bad_gz_sha,
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024,
	fetcher: (url, out_path) => {
		system([ '/bin/cp', '-f', bad_gz, out_path ]);
		return { ok: true, rc: 0 };
	}
});
check(corrupt_gz_res.ok === false && corrupt_gz_res.code == common.ERR_VALIDATE_FAILED &&
	fs.stat(target_bin) == null && fs.stat(dl_work_dir) == null,
	'install_core fails fast with E_VALIDATE_FAILED on corrupt gzip at stage 2 and cleans up work_dir');

let isize_space_res = cm.install_core({
	source: 'github',
	channel: 'stable',
	bin_path: target_bin,
	work_dir: dl_work_dir,
	task_file: task_file,
	state_file: state_file,
	download_url: 'https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-arm64-musl.tar.gz',
	asset_name: 'sing-box-1.14.4-linux-arm64-musl.tar.gz',
	asset_size: fs.stat(built_tgz).size,
	digest: 'sha256:' + built_sha256,
	tmp_free_bytes: 3 * 1024 * 1024 + tgz_isize - 1,
	target_free_bytes: 200 * 1024 * 1024,
	same_fs: false,
	fetcher: (url, out_path) => {
		system([ '/bin/cp', '-f', built_tgz, out_path ]);
		return { ok: true, rc: 0 };
	}
});
check(isize_space_res.ok === false && isize_space_res.code == common.ERR_DISK_SPACE &&
	fs.stat(target_bin) == null && fs.stat(dl_work_dir) == null,
	'install_core fails fast with E_DISK_SPACE at stage 2 when ISIZE + 3 MiB exceeds free space and cleans up work_dir');

// 4a-4. same_fs=true end-to-end zero-copy atomic install succeeds with 3 MiB reserve
let same_fs_bin = work_dir + '/etc_nimbus_bin/sing-box-samefs';
let same_fs_res = cm.install_core({
	source: 'github',
	channel: 'stable',
	bin_path: same_fs_bin,
	work_dir: dl_work_dir,
	task_file: task_file,
	state_file: state_file,
	skip_reload: true,
	download_url: 'https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-arm64-musl.tar.gz',
	asset_name: 'sing-box-1.14.4-linux-arm64-musl.tar.gz',
	asset_size: fs.stat(built_tgz).size,
	digest: 'sha256:' + built_sha256,
	tmp_free_bytes: 4 * 1024 * 1024,
	target_free_bytes: 4 * 1024 * 1024,
	same_fs: true,
	fetcher: (url, out_path) => {
		system([ '/bin/cp', '-f', built_tgz, out_path ]);
		return { ok: true, rc: 0 };
	}
});
check(same_fs_res.ok === true && same_fs_res.installed_version == '1.14.4' &&
	fs.stat(same_fs_bin) != null && fs.stat(dl_work_dir) == null,
	'install_core completes same_fs zero-copy atomic install with 3 MiB reserve and cleans up work_dir');

// 4b. Test GitHub installation verified against Sha256Sums
let reloaded = false;
let gh_ok_res = cm.install_core({
	source: 'github',
	channel: 'stable',
	bin_path: target_bin,
	work_dir: dl_work_dir,
	task_file: task_file,
	state_file: state_file,
	openwrt_arch: 'aarch64_cortex-a53',
	release_json: replace(rel_fixture_raw, 'b95e25f921dc5e17a4cf13327243d1177642c7e35425bf5372862c477c359f56', built_sha256),
	sha256sums_text: sha256sums_content,
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024,
	on_reload: () => {
		reloaded = true;
		return true;
	},
	fetcher: (url, out_path) => {
		system([ '/bin/cp', '-f', built_tgz, out_path ]);
		return { ok: true, rc: 0 };
	}
});
check(gh_ok_res.ok === true && gh_ok_res.installed_version == '1.14.4' && reloaded === true,
	'install_core (source=github) verifies SHA256, extracts binary, checks version, atomically installs, and reloads');
let st_installed = fs.stat(target_bin);
check(st_installed != null && (st_installed.mode & 0777) == 0755 && fs.stat(dl_work_dir) == null,
	'installed sing-box binary has 0755 permissions and work_dir is cleaned up');
let t_status = cm.get_task_status({ task_file: task_file });
check(t_status.state == 'done' && t_status.progress == 100 && t_status.installed_version == '1.14.4',
	'core_task.json records state=done, progress=100, installed_version=1.14.4');

// 5. Test "upload" installation from /tmp/nimbus-upload.bin and cleanup on both failure and success
let upload_tgz = common.UPLOAD_BIN_PATH;
check(system([ '/bin/cp', '-f', built_tgz, upload_tgz ]) == 0 && fs.stat(upload_tgz) != null,
	'stage /tmp/nimbus-upload.bin');

let target_bin_upload = work_dir + '/etc_nimbus_bin/sing-box-uploaded';
let up_ok = cm.install_core({
	source: 'upload',
	bin_path: target_bin_upload,
	work_dir: dl_work_dir,
	task_file: task_file,
	state_file: state_file,
	skip_reload: true,
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024
});
check(up_ok.ok === true && up_ok.installed_version == '1.14.4' && fs.stat(target_bin_upload) != null,
	'install_core (source=upload) extracts /tmp/nimbus-upload.bin and installs binary');
check(fs.stat(upload_tgz) == null && fs.stat(dl_work_dir) == null,
	'install_core (source=upload) cleans up /tmp/nimbus-upload.bin and temp dir');

// Test broken upload cleanup
check(common.atomic_write(upload_tgz, '#!/bin/sh\nexit 1\n', 0755), 'stage broken uploaded binary');
let up_fail = cm.install_core({
	source: 'upload',
	bin_path: target_bin_upload,
	work_dir: dl_work_dir,
	task_file: task_file,
	state_file: state_file,
	skip_reload: true,
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024
});
check(up_fail.ok === false && up_fail.code == common.ERR_VALIDATE_FAILED,
	'install_core (source=upload) rejects binary that fails version verification');
check(fs.stat(upload_tgz) == null && fs.stat(dl_work_dir) == null,
	'install_core (source=upload) cleans up /tmp/nimbus-upload.bin even when verification fails');

// 6. Verify unsupported source is rejected in v1.0
let bad_src = cm.install_core({ source: 'custom_url' });
check(bad_src.ok === false && bad_src.code == common.ERR_INVALID_ARG,
	'v1.0 install_core only accepts "github" and "upload" sources');

// 7. Verify get_core_info
let info_bin_dir = work_dir + '/info_bin_dir';
check(common.ensure_dir(info_bin_dir, 0755) &&
	system([ '/bin/cp', '-f', target_bin, info_bin_dir + '/sing-box-stable' ]) == 0,
	'seed info_bin_dir/sing-box-stable');
let info_uci = {
	core: {
		bin_dir: info_bin_dir,
		active_bin: info_bin_dir + '/sing-box-stable'
	}
};
let info_state_file = work_dir + '/info_state.json';
let info_pid_file = work_dir + '/info_missing.pid';
check(state_store.write({ state: 'running' }, info_state_file), 'seed running state for get_core_info');
let info = cm.get_core_info(info_uci, {
	openwrt_arch: 'x86_64',
	system_core_dirs: [],
	state_file: info_state_file,
	pid_file: info_pid_file,
	tmp_free_kb: 120000,
	target_free_kb: 80000
});
check(info.ok === true &&
	info.active_bin == info_bin_dir + '/sing-box-stable' &&
	info.active_missing === false &&
	info.service_active === true &&
	info.arch.target == 'amd64' &&
	info.slots?.stable?.exists === true &&
	info.slots?.stable?.executable === true &&
	info.slots?.stable?.version == '1.14.4' &&
	info.slots?.stable?.active === true &&
	info.slots?.stable?.deletable === false &&
	info.disk.tmp_free_kb == 120000,
	'get_core_info returns service_active=true and deletable=false for active slot while running');

check(state_store.write({ state: 'stopped' }, info_state_file), 'seed stopped state for get_core_info');
let info_stopped = cm.get_core_info(info_uci, {
	openwrt_arch: 'x86_64',
	system_core_dirs: [],
	state_file: info_state_file,
	pid_file: info_pid_file,
	tmp_free_kb: 120000,
	target_free_kb: 80000
});
check(info_stopped.ok === true &&
	info_stopped.service_active === false &&
	info_stopped.slots?.stable?.active === true &&
	info_stopped.slots?.stable?.deletable === true,
	'get_core_info marks active managed slot deletable=true when service is stopped');

let self_pid = fs.readlink('/proc/self');
check(common.atomic_write(info_pid_file, self_pid + '\n', 0644), 'seed live pid for get_core_info pid_file fallback');
let info_pid_alive = cm.get_core_info(info_uci, {
	openwrt_arch: 'x86_64',
	system_core_dirs: [],
	state_file: info_state_file,
	pid_file: info_pid_file,
	tmp_free_kb: 120000,
	target_free_kb: 80000
});
check(info_pid_alive.ok === true &&
	info_pid_alive.service_active === true &&
	info_pid_alive.slots?.stable?.active === true &&
	info_pid_alive.slots?.stable?.deletable === false,
	'get_core_info treats live sing-box.pid as service_active=true even when state.json is stopped');
fs.unlink(info_pid_file);

// 8. Regression test: post-reload state.json preservation (no stale clobber & no lock held across reload)
let lock_file = work_dir + '/nimbus.lock';
let reg_state_file = work_dir + '/reg_state.json';
let reg_bin = work_dir + '/etc_nimbus_bin/sing-box-reg';

// 8a. Failed reload transitions state.json to lockdown; install_core must preserve lockdown & reload fields
check(state_store.write({
	state: 'running',
	config_hash: 'pre_hash',
	warnings: [],
	last_error: null,
	core: { bin_path: reg_bin, version: '1.14.3', bin_sha256: 'old_sha' }
}, reg_state_file), 'seed running state for failed-reload preservation test');

let lock_free_during_reload_fail = false;
let reg_fail_reload = cm.install_core({
	source: 'github',
	channel: 'stable',
	bin_path: reg_bin,
	work_dir: dl_work_dir,
	task_file: task_file,
	state_file: reg_state_file,
	lock_file: lock_file,
	download_url: 'https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-arm64-musl.tar.gz',
	asset_name: 'sing-box-1.14.4-linux-arm64-musl.tar.gz',
	digest: 'sha256:' + built_sha256,
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024,
	fetcher: (url, out_path) => {
		system([ '/bin/cp', '-f', built_tgz, out_path ]);
		return { ok: true, rc: 0 };
	},
	on_reload: () => {
		let lfh = common.acquire_lock(0, lock_file);
		if (lfh) {
			lock_free_during_reload_fail = true;
			common.release_lock(lfh);
		}
		state_store.write({
			state: 'lockdown',
			last_error: 'sing-box check failed after core upgrade',
			config_hash: 'pre_hash',
			warnings: [ state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, 'lockdown dns warning') ],
			effective: { redirect_port: 7891, tproxy_port: 7892 },
			apis: { clash_api: { detected: true } },
			access: { enabled: true, v4_count: 5, v6_count: 2 },
			core: { bin_path: reg_bin, version: '1.14.3', bin_sha256: 'old_sha' }
		}, reg_state_file);
		return false;
	}
});
check(reg_fail_reload.ok === true && reg_fail_reload.reloaded === false,
	'install_core finishes cleanly even when reload returns false');
check(lock_free_during_reload_fail === true,
	'install_core does NOT hold nimbus.lock across on_reload');
let st_after_fail_reload = state_store.read(reg_state_file);
check(st_after_fail_reload.state == 'lockdown' &&
	st_after_fail_reload.last_error == 'sing-box check failed after core upgrade' &&
	st_after_fail_reload.config_hash == 'pre_hash' &&
	st_after_fail_reload.warnings[0]?.message == 'lockdown dns warning' &&
	st_after_fail_reload.effective?.redirect_port == 7891 &&
	st_after_fail_reload.apis?.clash_api?.detected === true &&
	st_after_fail_reload.access?.v4_count == 5 &&
	st_after_fail_reload.core?.bin_path == reg_bin &&
	st_after_fail_reload.core?.version == '1.14.4' &&
	st_after_fail_reload.core?.bin_sha256 == 'old_sha',
	'install_core preserves lockdown state, warnings, effective, apis, access, and core.bin_sha256 after failed reload');

// 8b. Successful reload updates config_hash, warnings, apis, core.bin_sha256; install_core preserves all of them
check(state_store.write({
	state: 'running',
	config_hash: 'old_hash_1',
	warnings: [],
	last_error: null
}, reg_state_file), 'seed running state for successful-reload preservation test');

let reg_ok_reload = cm.install_core({
	source: 'github',
	channel: 'stable',
	bin_path: reg_bin,
	work_dir: dl_work_dir,
	task_file: task_file,
	state_file: reg_state_file,
	lock_file: lock_file,
	download_url: 'https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-arm64-musl.tar.gz',
	asset_name: 'sing-box-1.14.4-linux-arm64-musl.tar.gz',
	digest: 'sha256:' + built_sha256,
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024,
	fetcher: (url, out_path) => {
		system([ '/bin/cp', '-f', built_tgz, out_path ]);
		return { ok: true, rc: 0 };
	},
	on_reload: () => {
		state_store.write({
			state: 'running',
			config_hash: 'new_hash_2',
			warnings: [ state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, 'reload warning') ],
			last_error: null,
			apis: { singbox_api: { detected: true } },
			core: { bin_path: reg_bin, version: '1.14.4', bin_sha256: 'new_bin_sha_from_reload' }
		}, reg_state_file);
		return true;
	}
});
check(reg_ok_reload.ok === true && reg_ok_reload.reloaded === true,
	'install_core reloads running service');
let st_after_ok_reload = state_store.read(reg_state_file);
check(st_after_ok_reload.state == 'running' &&
	st_after_ok_reload.config_hash == 'new_hash_2' &&
	st_after_ok_reload.warnings[0]?.message == 'reload warning' &&
	st_after_ok_reload.apis?.singbox_api?.detected === true &&
	st_after_ok_reload.core?.bin_path == reg_bin &&
	st_after_ok_reload.core?.version == '1.14.4' &&
	st_after_ok_reload.core?.bin_sha256 == 'new_bin_sha_from_reload',
	'install_core preserves config_hash, warnings, apis, and core.bin_sha256 written by successful reload');

// 8c. Lock contention before binary replacement must fail fast with E_LOCKED and clean up without touching target binary
let pre_lock_bin_bytes = fs.readfile(reg_bin);
let held_install_lock = common.acquire_lock(0, lock_file);
check(held_install_lock != null, 'acquire lock externally for install_core contention test');
let lock_contend_res = cm.install_core({
	source: 'github',
	channel: 'stable',
	bin_path: reg_bin,
	work_dir: dl_work_dir,
	task_file: task_file,
	state_file: reg_state_file,
	lock_file: lock_file,
	lock_timeout_ms: 40,
	download_url: 'https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-arm64-musl.tar.gz',
	asset_name: 'sing-box-1.14.4-linux-arm64-musl.tar.gz',
	digest: 'sha256:' + built_sha256,
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024,
	fetcher: (url, out_path) => {
		system([ '/bin/cp', '-f', built_tgz, out_path ]);
		return { ok: true, rc: 0 };
	}
});
common.release_lock(held_install_lock);
check(lock_contend_res.ok === false && lock_contend_res.code == common.ERR_LOCKED,
	'install_core fails fast with E_LOCKED when nimbus.lock cannot be acquired before binary replacement');
check(fs.readfile(reg_bin) == pre_lock_bin_bytes,
	'install_core leaves existing target binary untouched on lock contention');
check(fs.stat(dl_work_dir) == null && common.read_json(task_file)?.state == 'failed',
	'install_core cleans up work_dir and marks task failed on lock contention');

// 9. Dual-slot core management: strict prerelease selection, inactive-slot install without reload, and dual-slot update checks
let mixed_releases_json = sprintf('%.2J', [
	{
		tag_name: 'v1.14.5',
		prerelease: false,
		draft: false,
		published_at: '2026-11-30T10:00:00Z',
		assets: [
			{
				name: 'sing-box-1.14.5-linux-arm64-musl.tar.gz',
				size: 1024,
				browser_download_url: 'https://github.com/SagerNet/sing-box/releases/download/v1.14.5/sing-box-1.14.5-linux-arm64-musl.tar.gz'
			}
		]
	},
	{
		tag_name: 'v1.15.0-alpha.14',
		prerelease: true,
		draft: false,
		published_at: '2026-11-28T10:00:00Z',
		assets: [
			{
				name: 'sing-box-1.15.0-alpha.14-linux-arm64-musl.tar.gz',
				size: 1024,
				browser_download_url: 'https://github.com/SagerNet/sing-box/releases/download/v1.15.0-alpha.14/sing-box-1.15.0-alpha.14-linux-arm64-musl.tar.gz'
			}
		]
	}
]);

let strict_pre = cm.parse_release_info(mixed_releases_json, det_from_file, { channel: 'prerelease' });
check(strict_pre.ok === true && strict_pre.latest_version == '1.15.0-alpha.14' && strict_pre.prerelease === true,
	'prerelease channel strictly selects prerelease=true even when a newer stable patch is first in GitHub releases');

let strict_stable = cm.parse_release_info(mixed_releases_json, det_from_file, { channel: 'stable' });
check(strict_stable.ok === true && strict_stable.latest_version == '1.14.5' && strict_stable.prerelease === false,
	'stable channel strictly selects prerelease=false');

let no_pre_err = cm.parse_release_info(rel_fixture_raw, det_from_file, { channel: 'prerelease' });
check(no_pre_err.ok === false && no_pre_err.code == common.ERR_NOT_FOUND,
	'prerelease channel returns E_NOT_FOUND instead of falling back to stable when no prerelease exists');

let dual_dir = work_dir + '/dual_bin';
let dual_uci = {
	core: {
		'.type': 'core',
		'.name': 'core',
		bin_dir: dual_dir,
		active_bin: dual_dir + '/sing-box-stable',
		repo: 'SagerNet/sing-box'
	}
};

// Build a prerelease tar.gz archive with version 1.15.0-alpha.14
let pre_pkg_dir = work_dir + '/pkg_pre/sing-box-1.15.0-alpha.14-linux-arm64-musl';
check(common.ensure_dir(pre_pkg_dir, 0755), 'create pre_pkg_dir');
check(common.atomic_write(pre_pkg_dir + '/sing-box',
	'#!/bin/sh\nif [ "$1" = "version" ]; then\n\tprintf "sing-box version 1.15.0-alpha.14\\n"\n\texit 0\nfi\nexit 0\n',
	0755), 'create mock prerelease sing-box binary');
let pre_tgz = work_dir + '/sing-box-1.15.0-alpha.14-linux-arm64-musl.tar.gz';
check(system([ '/bin/tar', '-czf', pre_tgz, '-C', work_dir + '/pkg_pre', 'sing-box-1.15.0-alpha.14-linux-arm64-musl' ]) == 0,
	'build prerelease tar.gz');
let pre_sha = common.sha256_file(pre_tgz);

let dual_state = work_dir + '/dual_state.json';
check(state_store.write({
	state: 'running',
	core: { channel: 'stable', bin_path: dual_dir + '/sing-box-stable', version: '1.14.4' }
}, dual_state), 'seed running state on stable slot');

let inactive_reload_called = false;
let inst_pre_inactive = cm.install_core({
	uci: dual_uci,
	channel: 'prerelease',
	source: 'github',
	work_dir: dl_work_dir,
	task_file: task_file,
	state_file: dual_state,
	lock_file: lock_file,
	download_url: 'https://github.com/SagerNet/sing-box/releases/download/v1.15.0-alpha.14/sing-box-1.15.0-alpha.14-linux-arm64-musl.tar.gz',
	asset_name: 'sing-box-1.15.0-alpha.14-linux-arm64-musl.tar.gz',
	digest: 'sha256:' + pre_sha,
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024,
	fetcher: (url, out_path) => {
		system([ '/bin/cp', '-f', pre_tgz, out_path ]);
		return { ok: true, rc: 0 };
	},
	on_reload: () => {
		inactive_reload_called = true;
		return true;
	}
});
check(inst_pre_inactive.ok === true &&
	inst_pre_inactive.channel == 'prerelease' &&
	inst_pre_inactive.installed_version == '1.15.0-alpha.14' &&
	inst_pre_inactive.reloaded === false &&
	inactive_reload_called === false &&
	fs.stat(dual_dir + '/sing-box-prerelease') != null,
	'installing inactive prerelease slot does NOT reload running service on stable slot');
check(state_store.read(dual_state)?.core?.version == '1.14.4',
	'installing inactive slot leaves running state.json.core untouched');

let inst_stable_active = cm.install_core({
	uci: dual_uci,
	channel: 'stable',
	source: 'github',
	work_dir: dl_work_dir,
	task_file: task_file,
	state_file: dual_state,
	lock_file: lock_file,
	download_url: 'https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-arm64-musl.tar.gz',
	asset_name: 'sing-box-1.14.4-linux-arm64-musl.tar.gz',
	digest: 'sha256:' + built_sha256,
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024,
	fetcher: (url, out_path) => {
		system([ '/bin/cp', '-f', built_tgz, out_path ]);
		return { ok: true, rc: 0 };
	},
	on_reload: () => true
});
check(inst_stable_active.ok === true && inst_stable_active.reloaded === true &&
	fs.stat(dual_dir + '/sing-box-stable') != null,
	'installing active stable slot reloads running service');

let dual_info = cm.get_core_info(dual_uci, {
	openwrt_arch: 'aarch64_cortex-a53',
	system_core_dirs: [],
	tmp_free_kb: 100000,
	target_free_kb: 90000
});
check(dual_info.ok === true &&
	dual_info.active_bin == dual_dir + '/sing-box-stable' &&
	dual_info.active_missing === false &&
	dual_info.slots?.stable?.version == '1.14.4' &&
	dual_info.slots?.stable?.active === true &&
	dual_info.slots?.prerelease?.version == '1.15.0-alpha.14' &&
	dual_info.slots?.prerelease?.active === false,
	'get_core_info reports both stable and prerelease slots with exact versions and active_bin');

let chk_all = cm.check_update(dual_uci, {
	channel: 'all',
	openwrt_arch: 'aarch64_cortex-a53',
	release_json: mixed_releases_json
});
check(chk_all.ok === true &&
	chk_all.channels?.stable?.latest_version == '1.14.5' &&
	chk_all.channels?.stable?.update_available === true &&
	chk_all.channels?.prerelease?.latest_version == '1.15.0-alpha.14' &&
	chk_all.channels?.prerelease?.update_available === false,
	'check_update(channel="all") compares each slot against its own installed version');

// 10. Regression tests: single-request channel="all", gzip API decompression, bounded API timeouts, and fallback
let fetched_urls = [];
let chk_single_req = cm.check_update(dual_uci, {
	channel: 'all',
	openwrt_arch: 'aarch64_cortex-a53',
	fetcher: (url, out_path) => {
		push(fetched_urls, url);
		common.atomic_write(out_path, mixed_releases_json, 0600);
		return { ok: true, rc: 0 };
	}
});
check(chk_single_req.ok === true &&
	length(fetched_urls) == 1 &&
	fetched_urls[0] == 'https://api.github.com/repos/SagerNet/sing-box/releases?per_page=6' &&
	chk_single_req.channels?.stable?.latest_version == '1.14.5' &&
	chk_single_req.channels?.prerelease?.latest_version == '1.15.0-alpha.14',
	'check_update(channel="all") fetches releases?per_page=6 once and resolves both channels');

// 10b. Gzipped GitHub API response is transparently decompressed and curl receives Accept-Encoding: gzip & bounded timeouts
let mixed_plain_file = work_dir + '/mixed_releases.json';
let mixed_gz_file = work_dir + '/mixed_releases.json.gz';
check(common.atomic_write(mixed_plain_file, mixed_releases_json, 0600), 'write mixed_releases.json');
let gzip_bin = fs.access('/bin/gzip', 'x') ? '/bin/gzip' : '/usr/bin/gzip';
check(system([ '/bin/sh', '-c', 'exec "$1" -c "$2" >"$3"', 'sh', gzip_bin, mixed_plain_file, mixed_gz_file ]) == 0,
	'compress mixed_releases.json with gzip');

let recorded_api_argvs = [];
let chk_gzip = cm.check_update(dual_uci, {
	channel: 'all',
	openwrt_arch: 'aarch64_cortex-a53',
	runner: (argv) => {
		push(recorded_api_argvs, argv);
		let out_idx = index(argv, '-o');
		if (out_idx >= 0 && out_idx + 1 < length(argv))
			system([ '/bin/cp', '-f', mixed_gz_file, argv[out_idx + 1] ]);
		return { rc: 0 };
	}
});
check(chk_gzip.ok === true &&
	length(recorded_api_argvs) == 1 &&
	index(recorded_api_argvs[0], 'Accept-Encoding: gzip') >= 0 &&
	index(recorded_api_argvs[0], 'Accept: application/vnd.github+json') >= 0 &&
	index(recorded_api_argvs[0], '--connect-timeout') >= 0 &&
	recorded_api_argvs[0][index(recorded_api_argvs[0], '--connect-timeout') + 1] == '6' &&
	index(recorded_api_argvs[0], '--max-time') >= 0 &&
	recorded_api_argvs[0][index(recorded_api_argvs[0], '--max-time') + 1] == '12' &&
	chk_gzip.channels?.stable?.latest_version == '1.14.5' &&
	chk_gzip.channels?.prerelease?.latest_version == '1.15.0-alpha.14',
	'check_update requests gzip with bounded API timeouts (6s/12s) and decompresses gzipped GitHub JSON');

// 10c. When first page has only prereleases, channel="all" falls back to releases/latest for stable
let pre_only_json = sprintf('%.2J', [
	{
		tag_name: 'v1.15.0-alpha.14',
		prerelease: true,
		draft: false,
		published_at: '2026-11-28T10:00:00Z',
		assets: [
			{
				name: 'sing-box-1.15.0-alpha.14-linux-arm64-musl.tar.gz',
				size: 1024,
				browser_download_url: 'https://github.com/SagerNet/sing-box/releases/download/v1.15.0-alpha.14/sing-box-1.15.0-alpha.14-linux-arm64-musl.tar.gz'
			}
		]
	}
]);
let fb_urls = [];
let chk_fb = cm.check_update(dual_uci, {
	channel: 'all',
	openwrt_arch: 'aarch64_cortex-a53',
	fetcher: (url, out_path) => {
		push(fb_urls, url);
		if (index(url, '/releases/latest') >= 0)
			common.atomic_write(out_path, rel_fixture_raw, 0600);
		else
			common.atomic_write(out_path, pre_only_json, 0600);
		return { ok: true, rc: 0 };
	}
});
check(chk_fb.ok === true &&
	length(fb_urls) == 2 &&
	index(fb_urls[0], '/releases?per_page=6') >= 0 &&
	index(fb_urls[1], '/releases/latest') >= 0 &&
	chk_fb.channels?.stable?.latest_version == '1.14.4' &&
	chk_fb.channels?.prerelease?.latest_version == '1.15.0-alpha.14',
	'check_update(channel="all") falls back to releases/latest when first page contains no stable release');

// 10d. Curl timeout returns E_NETWORK immediately without redundant second request
let timeout_calls = 0;
let chk_to = cm.check_update(dual_uci, {
	channel: 'all',
	openwrt_arch: 'aarch64_cortex-a53',
	runner: (argv) => {
		timeout_calls++;
		return { rc: 28 };
	}
});
check(chk_to.ok === false &&
	timeout_calls == 1 &&
	chk_to.code == common.ERR_NETWORK &&
	index(chk_to.error, 'timed out') >= 0,
	'check_update(channel="all") fails fast with E_NETWORK on curl timeout without issuing a second request');

// 11. System core auto-discovery, release_type classification, upload auto-routing, and precheck_switch_core
check(cb.classify_core_release_type('1.14.4') == 'stable' &&
	cb.classify_core_release_type('1.14.4+build.1') == 'stable' &&
	cb.classify_core_release_type('1.15.0-alpha.14') == 'prerelease' &&
	cb.classify_core_release_type('1.15.0-beta.2+git123') == 'prerelease' &&
	cb.classify_core_release_type('custom-dev') == 'unknown' &&
	cb.classify_core_release_type(null) == 'unknown',
	'classify_core_release_type classifies stable, prerelease, and unknown version strings');

let sys_dir = work_dir + '/sys_core_dir';
check(common.ensure_dir(sys_dir, 0755), 'create sys_core_dir');
let sys_bin = sys_dir + '/sing-box';
check(common.atomic_write(sys_bin,
	'#!/bin/sh\nif [ "$1" = "version" ]; then\n\tprintf "sing-box version 1.14.2\\n"\n\texit 0\nfi\nexit 0\n',
	0755), 'create mock system sing-box');
let sys_canon = fs.realpath(sys_bin);

let empty_active_uci = {
	core: {
		bin_dir: dual_dir,
		active_bin: ''
	}
};
let info_empty_active = cm.get_core_info(empty_active_uci, {
	openwrt_arch: 'aarch64_cortex-a53',
	system_core_dirs: [ sys_dir ],
	tmp_free_kb: 100000,
	target_free_kb: 90000
});
check(info_empty_active.ok === true &&
	info_empty_active.active_bin == null &&
	info_empty_active.active_missing === false &&
	length(info_empty_active.system_cores) == 1 &&
	info_empty_active.system_cores[0].bin_path == sys_canon &&
	info_empty_active.system_cores[0].version == '1.14.2' &&
	info_empty_active.system_cores[0].release_type == 'stable' &&
	info_empty_active.system_cores[0].active === false,
	'get_core_info discovers system cores and returns active_bin=null, active_missing=false when active_bin is empty');

let info_missing_active = cm.get_core_info({
	core: {
		bin_dir: dual_dir,
		active_bin: work_dir + '/missing/sing-box'
	}
}, {
	openwrt_arch: 'aarch64_cortex-a53',
	system_core_dirs: [ sys_dir ],
	tmp_free_kb: 100000,
	target_free_kb: 90000
});
check(info_missing_active.ok === true &&
	info_missing_active.active_bin == work_dir + '/missing/sing-box' &&
	info_missing_active.active_missing === true,
	'get_core_info flags active_missing=true when configured active_bin does not exist');

let sys_active_uci = {
	core: {
		bin_dir: dual_dir,
		active_bin: sys_canon
	}
};
let info_sys_active = cm.get_core_info(sys_active_uci, {
	openwrt_arch: 'aarch64_cortex-a53',
	system_core_dirs: [ sys_dir ],
	tmp_free_kb: 100000,
	target_free_kb: 90000
});
check(info_sys_active.ok === true &&
	info_sys_active.active_bin == sys_canon &&
	info_sys_active.active_missing === false &&
	info_sys_active.system_cores[0].active === true &&
	info_sys_active.slots?.stable?.active === false &&
	info_sys_active.slots?.prerelease?.active === false,
	'get_core_info marks matching system core active and managed slots inactive');

// Auto-routed upload (no channel passed): prerelease -> sing-box-prerelease, stable/unknown -> sing-box-stable
let auto_dir = work_dir + '/auto_upload_bin';
let auto_uci = {
	core: {
		bin_dir: auto_dir,
		active_bin: auto_dir + '/sing-box-stable'
	}
};
let auto_reload_count = 0;
check(system([ '/bin/cp', '-f', pre_tgz, common.UPLOAD_BIN_PATH ]) == 0, 'stage prerelease upload');
let auto_up_pre = cm.install_core({
	uci: auto_uci,
	source: 'upload',
	work_dir: dl_work_dir,
	task_file: task_file,
	state_file: dual_state,
	lock_file: lock_file,
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024,
	on_reload: () => { auto_reload_count++; return true; }
});
check(auto_up_pre.ok === true &&
	auto_up_pre.channel == 'prerelease' &&
	auto_up_pre.release_type == 'prerelease' &&
	auto_up_pre.bin_path == auto_dir + '/sing-box-prerelease' &&
	auto_up_pre.reloaded === false &&
	auto_reload_count == 0 &&
	fs.stat(auto_dir + '/sing-box-prerelease') != null,
	'upload without channel auto-routes prerelease binary to sing-box-prerelease without reloading inactive slot');

check(common.atomic_write(common.UPLOAD_BIN_PATH,
	'#!/bin/sh\nif [ "$1" = "version" ]; then\n\tprintf "sing-box version custom-dev\\n"\n\texit 0\nfi\nexit 0\n',
	0755), 'stage unknown-version upload');
let upload_raw_inode = fs.stat(common.UPLOAD_BIN_PATH)?.inode;
let auto_up_unk = cm.install_core({
	uci: auto_uci,
	source: 'upload',
	work_dir: dl_work_dir,
	task_file: task_file,
	state_file: dual_state,
	lock_file: lock_file,
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024,
	on_reload: () => { auto_reload_count++; return true; }
});
check(auto_up_unk.ok === true &&
	auto_up_unk.channel == 'stable' &&
	auto_up_unk.release_type == 'unknown' &&
	auto_up_unk.bin_path == auto_dir + '/sing-box-stable' &&
	auto_up_unk.reloaded === true &&
	auto_reload_count == 1 &&
	upload_raw_inode != null &&
	fs.stat(auto_dir + '/sing-box-stable')?.inode == upload_raw_inode,
	'upload without channel routes unknown version string to sing-box-stable via zero-copy same-fs rename and reloads active slot');

// precheck_switch_core accepts managed slot and discovered system core, rejects arbitrary unmanaged paths
let sw_sys = cm.precheck_switch_core(sys_canon, {
	uci: dual_uci,
	system_core_dirs: [ sys_dir ],
	state_file: dual_state
});
check(sw_sys.ok === true &&
	sw_sys.bin_path == sys_canon &&
	sw_sys.managed === false &&
	sw_sys.channel == null &&
	sw_sys.release_type == 'stable' &&
	sw_sys.version == '1.14.2',
	'precheck_switch_core accepts discovered system sing-box binary');

let sw_managed = cm.precheck_switch_core(dual_dir + '/sing-box-prerelease', {
	uci: dual_uci,
	system_core_dirs: [ sys_dir ],
	state_file: dual_state
});
check(sw_managed.ok === true &&
	sw_managed.managed === true &&
	sw_managed.channel == 'prerelease' &&
	sw_managed.release_type == 'prerelease',
	'precheck_switch_core accepts managed slot path');

let slot_symlink = work_dir + '/external-link-to-prerelease';
check(fs.symlink(dual_dir + '/sing-box-prerelease', slot_symlink) === true,
	'create external symlink pointing to managed prerelease slot');
let sw_managed_link = cm.precheck_switch_core(slot_symlink, {
	uci: dual_uci,
	system_core_dirs: [ sys_dir ],
	state_file: dual_state
});
check(sw_managed_link.ok === true &&
	sw_managed_link.managed === true &&
	sw_managed_link.channel == 'prerelease' &&
	sw_managed_link.bin_path == dual_dir + '/sing-box-prerelease',
	'precheck_switch_core canonicalizes external symlink targeting managed slot to slot bin_path');

let sw_arbitrary = cm.precheck_switch_core(work_dir + '/etc_nimbus_bin/sing-box', {
	uci: dual_uci,
	system_core_dirs: [ sys_dir ],
	state_file: dual_state
});
check(sw_arbitrary.ok === false && sw_arbitrary.code == common.ERR_INVALID_ARG,
	'precheck_switch_core rejects arbitrary unmanaged binary path outside system_cores and managed slots');

// Fail-closed SHA256 verification when checksum_url is advertised
let sha_work_dir = work_dir + '/sha_fail_work';
let sha_bin_dir = work_dir + '/sha_fail_bins';
let sha_dl_fail = cm.install_core({
	uci: { core: { bin_dir: sha_bin_dir, repo: 'SagerNet/sing-box' } },
	source: 'github',
	channel: 'stable',
	download_url: 'https://example.com/sing-box.tar.gz',
	asset_name: 'sing-box.tar.gz',
	checksum_url: 'https://example.com/SHA256SUMS',
	work_dir: sha_work_dir,
	task_file: task_file,
	state_file: dual_state,
	lock_file: lock_file,
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024,
	fetcher: (url, out_path) => {
		if (index(url, 'SHA256SUMS') >= 0)
			return { ok: false, rc: 22 };
		common.atomic_write(out_path, 'dummy-archive-bytes', 0600);
		return { ok: true, rc: 0 };
	}
});
check(sha_dl_fail.ok === false && sha_dl_fail.code == common.ERR_NETWORK,
	'install_core fails closed with ERR_NETWORK when advertised checksum_url download fails');

let sha_missing_entry = cm.install_core({
	uci: { core: { bin_dir: sha_bin_dir, repo: 'SagerNet/sing-box' } },
	source: 'github',
	channel: 'stable',
	download_url: 'https://example.com/sing-box.tar.gz',
	asset_name: 'sing-box.tar.gz',
	checksum_url: 'https://example.com/SHA256SUMS',
	work_dir: sha_work_dir,
	task_file: task_file,
	state_file: dual_state,
	lock_file: lock_file,
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024,
	fetcher: (url, out_path) => {
		if (index(url, 'SHA256SUMS') >= 0) {
			common.atomic_write(out_path, '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  other-file.tar.gz\n', 0600);
			return { ok: true, rc: 0 };
		}
		common.atomic_write(out_path, 'dummy-archive-bytes', 0600);
		return { ok: true, rc: 0 };
	}
});
check(sha_missing_entry.ok === false && sha_missing_entry.code == common.ERR_VALIDATE_FAILED,
	'install_core fails closed with ERR_VALIDATE_FAILED when checksum file omits target asset');

// Explicit upload_bin_path must NOT fall back to or unlink common.UPLOAD_BIN_PATH
check(common.atomic_write(common.UPLOAD_BIN_PATH, 'decoy-upload-bytes', 0600), 'seed decoy UPLOAD_BIN_PATH');
let custom_missing_up = cm.install_core({
	uci: { core: { bin_dir: sha_bin_dir, repo: 'SagerNet/sing-box' } },
	source: 'upload',
	upload_bin_path: work_dir + '/does-not-exist-upload.bin',
	work_dir: sha_work_dir,
	task_file: task_file,
	state_file: dual_state,
	lock_file: lock_file
});
check(custom_missing_up.ok === false &&
	custom_missing_up.code == common.ERR_NOT_FOUND &&
	fs.readfile(common.UPLOAD_BIN_PATH) == 'decoy-upload-bytes',
	'install_core with explicit missing upload_bin_path does not fall back to or unlink UPLOAD_BIN_PATH');
fs.unlink(common.UPLOAD_BIN_PATH);

// core_install.lock contention must return E_LOCKED immediately without clobbering core_task.json or upload_bin_path
let core_lock_path = cm.resolve_core_lock_path({ lock_file: lock_file, task_file: task_file, state_file: dual_state });
let cl_fh = common.acquire_lock(0, core_lock_path);
check(cl_fh != null && cm.is_core_install_lock_held({ lock_file: lock_file }) === true,
	'is_core_install_lock_held reports true while core_install.lock is held');
let kept_task = { state: 'downloading', progress: 40, message: 'keep me', updated_at: time() - 300 };
common.write_json_atomic(task_file, kept_task, 0600);
let kept_upload = work_dir + '/kept-upload.bin';
common.atomic_write(kept_upload, 'keep-upload', 0600);
let cl_busy = cm.install_core({
	uci: { core: { bin_dir: sha_bin_dir, repo: 'SagerNet/sing-box' } },
	source: 'upload',
	upload_bin_path: kept_upload,
	task_file: task_file,
	state_file: dual_state,
	lock_file: lock_file
});
check(cl_busy.ok === false && cl_busy.code == common.ERR_LOCKED &&
	common.read_json(task_file)?.state == 'downloading' &&
	fs.readfile(kept_upload) == 'keep-upload',
	'install_core returns E_LOCKED without clobbering core_task.json or unlinking upload_bin_path when core_install.lock is held');
common.release_lock(cl_fh);
check(cm.is_core_install_lock_held({ lock_file: lock_file }) === false,
	'is_core_install_lock_held reports false after core_install.lock is released');
fs.unlink(kept_upload);

// Omitting work_dir allocates a unique temp directory and cleans it up cleanly
let uniq_up = work_dir + '/uniq-upload.bin';
check(system([ '/bin/cp', '-f', built_tgz, uniq_up ]) == 0, 'stage upload for unique work_dir test');
let uniq_target = work_dir + '/etc_nimbus_bin/sing-box-uniq';
let uniq_res = cm.install_core({
	source: 'upload',
	upload_bin_path: uniq_up,
	bin_path: uniq_target,
	task_file: task_file,
	state_file: dual_state,
	lock_file: lock_file,
	skip_reload: true,
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024
});
check(uniq_res.ok === true && fs.stat(uniq_target) != null && fs.stat(uniq_up) == null &&
	cm.is_core_install_lock_held({ lock_file: lock_file }) === false,
	'install_core without explicit work_dir allocates and cleans unique temp dir and releases core_install.lock');

// Changing UCI core.active_bin during reload must prevent second-lock state.json.core overwrite
let race_uci_dir = work_dir + '/race_uci';
let race_uci_save = race_uci_dir + '/.uci';
check(common.ensure_dir(race_uci_dir, 0755) && common.ensure_dir(race_uci_save, 0755), 'create race UCI dirs');
let race_bin_dir = work_dir + '/race_bin';
let race_stable = race_bin_dir + '/sing-box-stable';
let race_pre = race_bin_dir + '/sing-box-prerelease';
check(common.ensure_dir(race_bin_dir, 0755), 'create race bin dir');
check(common.atomic_write(race_uci_dir + '/nimbus',
	"config global 'global'\n\toption enabled '1'\n\n" +
	"config core 'core'\n\toption bin_dir '" + race_bin_dir + "'\n\toption active_bin '" + race_stable + "'\n",
	0644), 'seed race UCI config');
let race_state = work_dir + '/race_state.json';
state_store.write({
	state: 'running',
	core: { bin_path: race_pre, version: '1.15.0-alpha.1', channel: 'prerelease' }
}, race_state);
let race_up = work_dir + '/race-upload.bin';
check(system([ '/bin/cp', '-f', built_tgz, race_up ]) == 0, 'stage upload for UCI active_bin race test');
let race_res = cm.install_core({
	uci_confdir: race_uci_dir,
	uci_savedir: race_uci_save,
	source: 'upload',
	channel: 'stable',
	upload_bin_path: race_up,
	task_file: task_file,
	state_file: race_state,
	lock_file: lock_file,
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024,
	on_reload: () => {
		common.atomic_write(race_uci_dir + '/nimbus',
			"config global 'global'\n\toption enabled '1'\n\n" +
			"config core 'core'\n\toption bin_dir '" + race_bin_dir + "'\n\toption active_bin '" + race_pre + "'\n",
			0644);
		return true;
	}
});
let race_st_after = state_store.read(race_state);
check(race_res.ok === true && race_st_after?.core?.bin_path == race_pre && race_st_after?.core?.version == '1.15.0-alpha.1',
	'install_core re-reads UCI active_bin before patching st.core so concurrent switch is not overwritten');

// Boolean true download_via_proxy in UCI core section must be honored
let seen_proxy_arg = null;
let proxy_cfg_path = work_dir + '/proxy_cfg.json';
common.write_json_atomic(proxy_cfg_path, {
	inbounds: [ { type: 'mixed', listen: '127.0.0.1', listen_port: 17890 } ]
}, 0600);
cm.check_update({ core: { repo: 'SagerNet/sing-box', download_via_proxy: true } }, {
	arch_override: 'aarch64_generic',
	disable_gzip: true,
	config_file: proxy_cfg_path,
	runner: (argv) => {
		let idx = index(argv, '-x');
		if (idx < 0)
			idx = index(argv, '--proxy');
		if (idx >= 0)
			seen_proxy_arg = argv[idx + 1];
		return 22;
	}
});
check(seen_proxy_arg == 'http://127.0.0.1:17890', 'check_update honors boolean download_via_proxy: true with local proxy inbound');

// Direct unit tests for validate_install_args and commit_switch_core
let v_bad_src = cm.validate_install_args({ source: 'ftp' });
let v_bad_url = cm.validate_install_args({ source: 'github', channel: 'stable', download_url: 'ftp://x/y' });
let v_bad_dig = cm.validate_install_args({ source: 'github', channel: 'stable', digest: 'not-a-sha' });
let v_bad_sz = cm.validate_install_args({ source: 'github', channel: 'stable', asset_size: -1 });
let v_ok_gh = cm.validate_install_args({ source: 'github', channel: ' Prerelease ', download_url: 'https://example.com/a.tgz', asset_size: '1234' });
let v_up_bad_ch = cm.validate_install_args({ source: 'upload', channel: 'nightly' });
let v_up_ok_auto = cm.validate_install_args({ source: 'upload', channel: 'auto' });
let v_up_missing = cm.validate_install_args({ source: 'upload' }, { check_upload_file: true, upload_bin_path: work_dir + '/no-such-upload.bin' });
let v_sym_path = work_dir + '/sym-upload.bin';
fs.symlink('/etc/hosts', v_sym_path);
let v_up_sym = cm.validate_install_args({ source: 'upload' }, { check_upload_file: true, upload_bin_path: v_sym_path });
fs.unlink(v_sym_path);
check(v_bad_src.ok === false && v_bad_src.code == common.ERR_INVALID_ARG &&
	v_bad_url.ok === false && v_bad_url.code == common.ERR_INVALID_ARG &&
	v_bad_dig.ok === false && v_bad_dig.code == common.ERR_INVALID_ARG &&
	v_bad_sz.ok === false && v_bad_sz.code == common.ERR_INVALID_ARG &&
	v_ok_gh.ok === true && v_ok_gh.target_channel == 'prerelease' && v_ok_gh.asset_size == 1234 &&
	v_up_bad_ch.ok === false && v_up_bad_ch.code == common.ERR_INVALID_ARG &&
	v_up_ok_auto.ok === true && v_up_ok_auto.target_channel == null &&
	v_up_missing.ok === false && v_up_missing.code == common.ERR_NOT_FOUND &&
	v_up_sym.ok === false && v_up_sym.code == common.ERR_INVALID_ARG,
	'validate_install_args validates source, channel, url, digest, asset_size, and upload file checks uniformly');

let sw_uci_dir = work_dir + '/sw_uci';
let sw_uci_save = sw_uci_dir + '/.uci';
let sw_state = work_dir + '/sw_state.json';
common.ensure_dir(sw_uci_dir, 0755);
common.ensure_dir(sw_uci_save, 0755);
common.atomic_write(sw_uci_dir + '/nimbus', "config global 'global'\n\toption enabled '1'\n", 0644);
state_store.write({ state: 'stopped', core: { bin_path: '/old/sb', version: '1.0.0' } }, sw_state);
let sw_res_stop = cm.commit_switch_core({
	bin_path: race_stable,
	managed: true,
	channel: 'stable',
	release_type: 'stable',
	version: '1.14.4',
	bin_size: 100,
	bin_mtime: 200
}, { uci_confdir: sw_uci_dir, uci_savedir: sw_uci_save, bin_dir: race_bin_dir, state_file: sw_state, skip_reload: false });
check(sw_res_stop.ok === true && sw_res_stop.need_reload === false &&
	sw_res_stop.payload.reloaded === false &&
	common.uci_get_all('nimbus', sw_uci_dir, sw_uci_save)?.core?.active_bin == race_stable &&
	state_store.read(sw_state)?.core?.bin_path == race_stable &&
	state_store.read(sw_state)?.core?.bin_sha256 == null,
	'commit_switch_core commits UCI active_bin and patches st.core when service is stopped');
state_store.write({ state: 'running', core: { bin_path: race_stable, version: '1.14.4' } }, sw_state);
let sw_res_run = cm.commit_switch_core({
	bin_path: race_pre,
	managed: true,
	channel: 'prerelease',
	release_type: 'prerelease',
	version: '1.15.0-alpha.1',
	bin_size: 101,
	bin_mtime: 201
}, { uci_confdir: sw_uci_dir, uci_savedir: sw_uci_save, bin_dir: race_bin_dir, state_file: sw_state, skip_reload: false });
check(sw_res_run.ok === true && sw_res_run.need_reload === true && sw_res_run.payload.reloaded === true &&
	common.uci_get_all('nimbus', sw_uci_dir, sw_uci_save)?.core?.active_bin == race_pre &&
	state_store.read(sw_state)?.core?.bin_path == race_stable,
	'commit_switch_core signals need_reload=true and skips pre-reload st.core patch when enabled service is running');

printf('test_core_manager.uc: %d assertions passed\n', passed);
