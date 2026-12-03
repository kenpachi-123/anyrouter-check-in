"""AgentRouter 登录发奖验证与 OAuth 重登录。"""

from html import unescape
from html.parser import HTMLParser
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx


def login_checked_in(payload: dict) -> bool:
	data = payload.get('data') or {}
	return payload.get('success') is True and (
		payload.get('checked_in') is True or isinstance(data, dict) and data.get('checked_in') is True
	)


def verify_agentrouter_reward(before: dict | None, after: dict | None, *, checked_in: bool = False) -> bool:
	if before and after and before.get('success') and after.get('success') and before.get('id') != after.get('id'):
		return False
	if checked_in:
		return True
	if not before or not after or not before.get('success') or not after.get('success'):
		return False
	if before.get('id') is None or before.get('id') != after.get('id'):
		return False
	return after['total_quota_raw'] > before['total_quota_raw']


class _AuthorizationLinks(HTMLParser):
	def __init__(self):
		super().__init__()
		self.urls = []

	def handle_starttag(self, tag, attrs):
		attributes = dict(attrs)
		if tag == 'a' and attributes.get('href'):
			self.urls.append(attributes['href'])
		if tag == 'meta' and attributes.get('http-equiv', '').lower() == 'refresh':
			content = attributes.get('content', '')
			if ';' in content and '=' in content.split(';', 1)[1]:
				self.urls.append(content.split(';', 1)[1].split('=', 1)[1].strip().strip('"\''))


def authorize_oauth(
	provider: str, session: str, client_id: str, state: str, domains: list[str], *, proxy: str | None = None
) -> str:
	auth_origin = 'https://github.com' if provider == 'github' else 'https://connect.linux.do'
	path = '/login/oauth/authorize' if provider == 'github' else '/oauth/authorize'
	cookies = httpx.Cookies()
	if provider == 'github':
		for name, value in {
			'user_session': session,
			'__Host-user_session_same_site': session,
			'logged_in': 'yes',
		}.items():
			cookies.set(name, value, domain='github.com', path='/')
	else:
		cookies.set('_forum_session', session, domain='connect.linux.do', path='/')
	params = {'client_id': client_id, 'state': state, 'response_type': 'code'}
	if provider == 'github':
		params['scope'] = 'user:email'
	allowed_origins = {(urlsplit(domain).scheme, urlsplit(domain).netloc) for domain in domains}
	with httpx.Client(
		cookies=cookies,
		proxy=proxy,
		timeout=30,
		follow_redirects=False,
		headers={
			'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36',
			'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
			'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
			'Sec-Ch-Ua': '"Chromium";v="138", "Google Chrome";v="138", "Not.A/Brand";v="24"',
			'Sec-Ch-Ua-Mobile': '?0',
			'Sec-Ch-Ua-Platform': '"Linux"',
		},
	) as auth_client:
		response = auth_client.get(auth_origin + path, params=params)
		for _ in range(6):
			links = _AuthorizationLinks()
			links.feed(response.text)
			locations = [response.headers.get('location', ''), *links.urls]
			for location in filter(None, locations):
				parsed = urlsplit(urljoin(str(response.url), unescape(location)))
				if (parsed.scheme, parsed.netloc) not in allowed_origins or parsed.path != f'/api/oauth/{provider}':
					continue
				query = parse_qs(parsed.query)
				if query.get('state') != [state] or len(query.get('code', [])) != 1:
					raise RuntimeError('OAuth callback has invalid state or authorization code')
				return query['code'][0]
			location = response.headers.get('location')
			if not response.is_redirect or not location:
				break
			next_url = urljoin(str(response.url), location)
			parsed = urlsplit(next_url)
			if (parsed.scheme, parsed.netloc) != ('https', urlsplit(auth_origin).netloc):
				break
			if parsed.path == '/login' or parsed.path.startswith('/session'):
				break
			response = auth_client.get(next_url)
	raise RuntimeError(f'{provider} session expired or manual OAuth authorization required; renew {provider}_session')


def oauth_login(client, account, provider_config, headers, *, proxy=None) -> dict:
	domain = provider_config.domain.rstrip('/')
	provider = 'github' if account.github_session else 'linuxdo'
	response = client.get(f'{domain}/api/status', headers=headers)
	response.raise_for_status()
	status = response.json()
	client_id = (status.get('data') or {}).get(f'{provider}_client_id')
	if status.get('success') is not True or not client_id:
		raise RuntimeError(f'AgentRouter did not supply {provider} OAuth client ID')
	response = client.get(f'{domain}/api/oauth/state', headers=headers)
	response.raise_for_status()
	payload = response.json()
	state = payload.get('data')
	if payload.get('success') is not True or not isinstance(state, str) or not state:
		raise RuntimeError('AgentRouter did not supply OAuth state')
	code = authorize_oauth(
		provider,
		account.github_session or account.linuxdo_session,
		client_id,
		state,
		[domain, provider_config.fallback_domain or domain, 'https://agentrouter.org'],
		proxy=proxy,
	)
	response = client.get(
		f'{domain}/api/oauth/{provider}',
		headers=headers,
		params={'code': code, 'state': state, 'mode': 'login'},
	)
	response.raise_for_status()
	payload = response.json()
	if payload.get('success') is not True:
		raise RuntimeError('AgentRouter OAuth login failed')
	return payload
