backend_executable_name = 'credentialsd'
backend_build_dir = meson.current_build_dir()
base_id = 'xyz.iinuwa.credentialsd.Credentialsd'

version = meson.project_version()

nfc_dep = dependency('libnfc', version: '>=1.8.0', required: true)
pcsclite_dep = dependency('libpcsclite', version: '>=2.0.3', required: true)
ssl_dep = dependency('ssl', 'openssl', version: '>= 3.0', required: true)
udev_dep = dependency('udev', version: '>= 249', required: true)

if get_option('profile') == 'development'
  profile = 'Devel'
  vcs_tag = run_command('git', 'rev-parse', '--short', 'HEAD', check: false).stdout().strip()
  if vcs_tag == ''
    version_suffix = '-devel'
  else
    version_suffix = '-@0@'.format(vcs_tag)
  endif
  application_id = '@0@.@1@'.format(base_id, profile)
else
  profile = ''
  version_suffix = ''
  application_id = base_id
endif

if get_option('profile') == 'development'
  # Setup pre-commit hook for ensuring coding style is always consistent
  message('Setting up git pre-commit hook..')
  run_command('cp', '-f', 'hooks/pre-commit.hook', '.git/hooks/pre-commit', check: false)
endif

cargo_options = [
  '--manifest-path', meson.project_source_root() / meson.current_source_dir() / 'Cargo.toml',
]
cargo_options += [
  '--target-dir', cargo_target_dir,
]
if get_option('cargo_locked') == true
  cargo_options += '--locked'
endif
if get_option('cargo_offline') == true
  cargo_options += ['--offline']
endif
if get_option('enable_trusted_client_overrides')
  cargo_options += ['--features', 'trusted-client-overrides']
  warning('CREDSD_TRUSTED_CALLERS and CREDSD_TRUSTED_APP_IDS are enabled. Do not use this build outside development.')
endif
if get_option('test_authenticator')
  if get_option('profile') != 'development'
    error('test_authenticator requires -Dprofile=development')
  endif
  cargo_options += ['--features', 'test-authenticator']
endif

subdir('src')
subdir('tests')
