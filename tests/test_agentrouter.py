import json
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

import checkin
from utils.agentrouter import authorize_oauth, login_checked_in, verify_agentrouter_reward
from utils.browser import BrowserLoginResult
from utils.config import AccountConfig, AppConfig, load_accounts_config


def install_transport(monkeypatch, respond):
	client_type = httpx.Client
	transport = httpx.MockTransport(respond)
	monkeypatch.setattr(httpx, 'Client', lambda **kwargs: client_type(transport=transport, **kwargs))


@pytest.mark.parametrize(
	'value,expected', [(True, True), (False, False), ('false', False), ('true', False), (1, False)]
)
def test_reward_requires_boolean_marker(value, expected):
	assert login_checked_in({'success': True, 'data': {'checked_in': value}}) is expected
	assert not login_checked_in({'success': False, 'data': {'checked_in': True}})


def test_reward_uses_unrounded_total_and_checks_account_identity():
	before = {'success': True, 'id': 7, 'total_quota_raw': 10000000}
	after = {'success': True, 'id': 7, 'total_quota_raw': 12500000}
	assert verify_agentrouter_reward(before, after)
	assert not verify_agentrouter_reward(before, before)
	assert not verify_agentrouter_reward(before, dict(after, id=8))
	assert not verify_agentrouter_reward(before, dict(after, id=8), checked_in=True)
	assert not verify_agentrouter_reward(None, after)
	assert verify_agentrouter_reward(None, None, checked_in=True)


def test_session_queries_do_not_count_as_checkin(monkeypatch):
	install_transport(
		monkeypatch,
		lambda request: httpx.Response(
			200,
			json={'success': True, 'data': {'id': 7, 'quota': 10000000, 'used_quota': 500000}},
		),
	)
	provider = AppConfig.load_from_env().providers['agentrouter']
	account = AccountConfig(cookies={'session': 'platform-session'}, api_user='7', provider='agentrouter')
	success, before, after = checkin.run_check_in_requests(account.cookies, account, 'test', provider)
	assert not success
	assert before == after


@pytest.mark.parametrize('marker,expected', [(True, True), (False, False)])
def test_email_reward_never_uses_post_login_balance_as_baseline(monkeypatch, marker, expected):
	requests = []

	def respond(request):
		requests.append(request)
		return httpx.Response(200, json={'success': True, 'data': {'id': 7, 'quota': 10000000}})

	install_transport(monkeypatch, respond)
	provider = AppConfig.load_from_env().providers['agentrouter']
	account = AccountConfig(cookies=None, email='test@example.com', password='password', provider='agentrouter')
	success, before, after = checkin.run_check_in_requests(
		{'session': 'fresh'},
		account,
		'test',
		provider,
		checked_in=marker,
	)
	assert success is expected
	assert before is None
	assert after['success']
	assert len(requests) == 1


@pytest.mark.parametrize(
	'html,marker,reward,expected',
	[
		(False, True, 0, True),
		(True, True, 0, True),
		(False, False, 0, False),
		(False, False, 2500000, True),
	],
)
def test_oauth_relogin_preserves_state_session_and_scopes_github_cookie(monkeypatch, html, marker, reward, expected):
	platform_requests = []

	def respond(request):
		if request.url.host == 'github.com':
			assert request.url.params['client_id'] == 'discovered-client-id'
			assert 'user_session=github-secret' in request.headers['cookie']
			assert 'platform-session' not in request.headers.get('cookie', '')
			callback = 'https://agentrouter.org/api/oauth/github?code=secret-code&state=test-state'
			if html:
				return httpx.Response(200, text=f'<meta http-equiv="refresh" content="0;url={callback}">')
			return httpx.Response(302, headers={'Location': callback})
		platform_requests.append(request)
		assert 'github-secret' not in request.headers.get('cookie', '')
		if request.url.path == '/api/status':
			return httpx.Response(200, json={'success': True, 'data': {'github_client_id': 'discovered-client-id'}})
		if request.url.path == '/api/oauth/state':
			return httpx.Response(
				200,
				headers={'Set-Cookie': 'oauth_session=signed-state; Path=/'},
				json={'success': True, 'data': 'test-state'},
			)
		if request.url.path == '/api/oauth/github':
			assert request.url.params['state'] == 'test-state'
			assert 'oauth_session=signed-state' in request.headers['cookie']
			return httpx.Response(
				200,
				headers={'Set-Cookie': 'session=new-platform-session; Path=/'},
				json={'success': True, 'data': {'id': 7, 'checked_in': marker}},
			)
		quota = 10000000 + (reward if 'new-platform-session' in request.headers.get('cookie', '') else 0)
		return httpx.Response(200, json={'success': True, 'data': {'id': 7, 'quota': quota}})

	install_transport(monkeypatch, respond)
	provider = AppConfig.load_from_env().providers['agentrouter']
	account = AccountConfig(cookies=None, provider='agentrouter', github_session='github-secret')
	success, before, after = checkin.run_check_in_requests({}, account, 'test', provider)
	assert success is expected
	assert after['quota'] - before['quota'] == reward / 500000
	assert platform_requests[-1].headers['new-api-user'] == '7'


@pytest.mark.parametrize(
	'callback',
	[
		'https://agentrouter.org/api/oauth/github?code=secret&state=wrong',
		'https://attacker.invalid/api/oauth/github?code=secret&state=expected',
		'https://agentrouter.org/unrelated?code=secret&state=expected',
	],
)
def test_oauth_rejects_invalid_callback_without_visiting_it(monkeypatch, callback):
	requests = []

	def respond(request):
		requests.append(request)
		return httpx.Response(302, headers={'Location': callback})

	install_transport(monkeypatch, respond)
	with pytest.raises(RuntimeError):
		authorize_oauth('github', 'secret-session', 'client-id', 'expected', ['https://agentrouter.org'])
	assert len(requests) == 1


def test_oauth_account_can_omit_platform_session_and_api_user(monkeypatch):
	monkeypatch.setenv(
		'ANYROUTER_ACCOUNTS',
		json.dumps(
			[
				{'provider': 'agentrouter', 'github_session': 'secret-session'},
			]
		),
	)
	accounts = load_accounts_config()
	assert len(accounts) == 1
	assert accounts[0].has_oauth_session()


def test_linuxdo_oauth_uses_connect_cookie_and_validates_state(monkeypatch):
	def respond(request):
		assert request.url.host == 'connect.linux.do'
		assert request.url.path == '/oauth/authorize'
		assert request.headers['cookie'] == '_forum_session=linuxdo-secret'
		return httpx.Response(
			302,
			headers={
				'Location': 'https://agentrouter.org/api/oauth/linuxdo?code=linux-code&state=expected',
			},
		)

	install_transport(monkeypatch, respond)
	assert (
		authorize_oauth('linuxdo', 'linuxdo-secret', 'client', 'expected', ['https://agentrouter.org']) == 'linux-code'
	)


@pytest.mark.asyncio
async def test_oauth_fallback_preserves_configured_proxy(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)
	config = AppConfig.load_from_env()
	account = AccountConfig(cookies=None, provider='agentrouter', github_session='secret-session')
	requests = MagicMock(side_effect=[(False, None, None), (True, None, {'success': True})])
	monkeypatch.setattr(checkin, 'run_check_in_requests', requests)
	result = await checkin.check_in_account(account, 0, config)
	assert result[0] is True
	assert [call.args[3].domain for call in requests.call_args_list] == [
		'https://agentrouter.org',
		'https://ps.air-outer.com',
	]
	assert all(call.kwargs['use_proxy'] is True for call in requests.call_args_list)
	assert config.providers['agentrouter'].domain == 'https://agentrouter.org'


@pytest.mark.asyncio
async def test_partial_failure_returns_nonzero_exit(monkeypatch):
	accounts = [AccountConfig(cookies={}, name='success'), AccountConfig(cookies={}, name='failure')]
	monkeypatch.setattr(checkin, 'load_accounts_config', lambda: accounts)
	monkeypatch.setattr(checkin, 'load_balance_hash', lambda: None)
	monkeypatch.setattr(checkin, 'check_in_account', AsyncMock(side_effect=[(True, None, None), (False, None, None)]))
	monkeypatch.setattr(checkin.notify, 'push_message', MagicMock())
	with pytest.raises(SystemExit) as result:
		await checkin.main()
	assert result.value.code == 1


@pytest.mark.asyncio
async def test_agentrouter_email_login_forces_fresh_browser_and_checks_login_response(monkeypatch):
	provider = AppConfig.load_from_env().providers['agentrouter']
	provider.persist_profile = True
	context = AsyncMock()
	page = AsyncMock()
	context.new_page.return_value = page
	context.cookies.return_value = [{'name': 'session', 'value': 'fresh-session'}]
	response = AsyncMock()
	response.status = 200
	response.json.return_value = {'success': True, 'data': {'checked_in': True}}

	async def response_value():
		return response

	manager = MagicMock()
	manager.__aenter__ = AsyncMock(return_value=type('ResponseInfo', (), {'value': response_value()})())
	manager.__aexit__ = AsyncMock(return_value=False)
	page.expect_response = MagicMock(return_value=manager)
	launch = AsyncMock(return_value=context)
	monkeypatch.setattr(checkin, 'launch_login_context', launch)
	for name in ['prepare_browser_page', 'navigate_login_page', 'save_login_screenshot', 'login_with_email_form']:
		monkeypatch.setattr(checkin, name, AsyncMock())
	monkeypatch.setattr(checkin, 'has_session_cookie', AsyncMock(return_value=False))
	monkeypatch.setattr(checkin, 'verify_browser_login', AsyncMock(return_value={'id': 7}))
	result = await checkin.login_with_credentials('test', provider, 'agentrouter', 'test@example.com', 'password')
	assert launch.call_args.args[0].persist_profile is False
	assert result == BrowserLoginResult({'session': 'fresh-session'}, '7', checked_in=True)
	checkin.login_with_email_form.assert_awaited_once()
	context.close.assert_awaited_once()


def test_failed_notification_does_not_claim_checked_in():
	text = checkin.format_check_in_notification(
		{
			'name': 'test',
			'before_quota': 10,
			'after_quota': 10,
			'before_used': 0,
			'after_used': 0,
			'check_in_reward': 0,
			'usage_increase': 0,
			'balance_change': 0,
			'success': False,
		}
	)
	assert '今日已签到' not in text
	assert '未验证' in text
