from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest

from backend.config import settings
from backend.core import security
from backend.defense.adapters import WebhookContainmentAdapter


def test_auth_limit_normalization_bounds_and_expiry(monkeypatch):
    monkeypatch.setattr(settings, 'REDIS_URL', None)
    clock = Mock(return_value=10)
    monkeypatch.setattr(security.time, 'monotonic', clock)
    limiter = security.AuthRateLimiter(max_attempts=1, window_seconds=10, max_keys=2)
    keys = security.auth_limit_keys('login', '192.0.2.1', ' Alice@Example.TEST ')
    assert keys == security.auth_limit_keys('login', '192.0.2.1', 'alice@example.test')
    assert limiter.allow(keys)
    assert not limiter.allow(keys)
    other = security.auth_limit_keys('login', '192.0.2.2', 'bob@example.test')
    assert not limiter.allow(other)
    assert len(limiter._attempts) == 2
    clock.return_value = 20
    assert limiter.allow(other)
    assert len(limiter._attempts) == 2


@pytest.mark.parametrize('url,required,expected,redis_status', [
    (None, False, 200, 'not_configured'), (None, True, 503, 'not_configured'),
    ('redis://unused', False, 200, 'unhealthy'), ('redis://unused', True, 503, 'unhealthy'),
])
def test_redis_readiness(client, monkeypatch, url, required, expected, redis_status):
    import redis

    monkeypatch.setattr(settings, 'ENVIRONMENT', 'production')
    monkeypatch.setattr(settings, 'REDIS_URL', url)
    monkeypatch.setattr(settings, 'REDIS_REQUIRED', required)
    monkeypatch.setattr(settings, 'ASYNC_INGESTION_ENABLED', False)
    monkeypatch.setattr(settings, 'WORKERS', 1)
    monkeypatch.setattr(redis, 'from_url', Mock(side_effect=redis.ConnectionError('offline')))
    response = client.get('/health')
    assert response.status_code == expected
    assert response.json()['redis'] == redis_status


@pytest.mark.parametrize('url,code,expected', [
    (None, None, 'not_configured'), ('http:/broken', None, 'invalid_configuration'),
    ('https://example.test', None, 'dispatch_failed'),
    ('https://example.test', 302, 'dispatch_failed'),
    ('https://example.test', 500, 'dispatch_failed'), ('https://example.test', 204, None),
])
def test_webhook_dispatch(monkeypatch, url, code, expected):
    db = Mock()
    db.query.return_value.filter.return_value.first.return_value.configuration = {'webhook_url': url}
    action = SimpleNamespace(tenant_id='tenant-test', action_id='action', target_entity_id='test',
                             parameters={}, ttl_seconds=60, action_type=SimpleNamespace(value='test'),
                             scope=SimpleNamespace(value='test'), target_entity_type=SimpleNamespace(value='test'))
    post = Mock(side_effect=httpx.ConnectError('offline') if code is None else None,
                return_value=SimpleNamespace(status_code=code))
    monkeypatch.setattr(httpx.Client, 'post', post)
    adapter = WebhookContainmentAdapter()
    result = adapter.execute(action, db)
    assert result['success'] is (expected is None)
    if expected:
        assert result['status'] == expected
    assert post.call_count == int(expected not in {'not_configured', 'invalid_configuration'})
    assert adapter.rollback(action, db)['status'] == 'unsupported'
