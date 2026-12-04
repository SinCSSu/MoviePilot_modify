"""
验证站点认证信息处理与认证流程。
"""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from app.api.endpoints import site as site_endpoint
from app.application.site.auth import (
    force_site_auth_success,
    normalize_site_auth_config,
    normalize_site_auth_params,
)
from app.runtime.localization import LocaleHelper
from app.scheduler import reconcile as scheduler_reconcile
from app.schemas.site import SiteAuth
from app.schemas.types import SystemConfigKey
from app.startup.initializers import modules as module_initializer

HAIDAN_AUTH_SITES = {
    "haidan": {
        "params": {
            "id": {"name": "用户ID"},
            "passkey": {"name": "密钥"},
        }
    }
}

AUTH_SITES = {
    **HAIDAN_AUTH_SITES,
    "hdkyl": {"params": {"uid": {"name": "用户ID"}, "passkey": {"name": "密钥"}}},
}


def test_normalization_removes_other_site_credentials_without_mutating_input() -> None:
    """
    切换站点遗留的前缀凭据被过滤，当前站点和未知扩展字段继续兼容。
    """
    params = {"id": 123, "passkey": "current", "HDKYL_UID": 456, "HDKYL_PASSKEY": "old", "extra": "value"}
    original = dict(params)

    assert normalize_site_auth_params("haidan", params, AUTH_SITES) == {
        "HAIDAN_ID": 123, "HAIDAN_PASSKEY": "current", "extra": "value",
    }
    assert params == original


@pytest.mark.parametrize("site,params", [(None, None), ("unknown", {"field": "value"})])
def test_unrecognized_auth_configuration_keeps_legacy_parameters(site, params) -> None:
    """
    缺失或尚未识别的资源配置不能删除调用方提供的扩展参数。
    """
    assert normalize_site_auth_params(site, params, AUTH_SITES) == (params or {})


def test_normalize_site_auth_params_accepts_resource_field_names() -> None:
    """
    站点原始字段名应转换为认证资源读取的环境变量式键名。
    """
    assert normalize_site_auth_params(
        "haidan",
        {"id": 63632, "passkey": "secret"},
        HAIDAN_AUTH_SITES,
    ) == {"HAIDAN_ID": 63632, "HAIDAN_PASSKEY": "secret"}


def test_normalize_site_auth_config_preserves_unknown_fields() -> None:
    """
    认证配置中的扩展字段不能因参数规范化而丢失。
    """
    assert normalize_site_auth_config(
        {
            "site": "haidan",
            "params": {"id": 63632, "passkey": "secret", "extra": "value"},
        },
        HAIDAN_AUTH_SITES,
    ) == {
        "site": "haidan",
        "params": {
            "HAIDAN_ID": 63632,
            "HAIDAN_PASSKEY": "secret",
            "extra": "value",
        },
    }


def _patch_auth_endpoint(monkeypatch, helper: Mock, config: Mock) -> None:
    """
    替换认证端点的外部运行时依赖。
    """
    monkeypatch.setattr(site_endpoint, "SitesHelper", Mock(return_value=helper))
    monkeypatch.setattr(site_endpoint, "get_configured_system_config", Mock(return_value=config))
    monkeypatch.setattr(site_endpoint, "get_plugin_manager", Mock(return_value=Mock()))
    monkeypatch.setattr(site_endpoint, "get_scheduler", Mock(return_value=Mock()))
    monkeypatch.setattr(site_endpoint, "init_commands", Mock())
    monkeypatch.setattr(site_endpoint, "register_plugin_api", Mock())


def test_auth_site_normalizes_parameters_before_check_and_persist(monkeypatch) -> None:
    """
    强制认证模式下端点不调用真实资源校验，但仍以规范化键名持久化配置。
    """
    helper = Mock()
    helper.get_authsites.return_value = AUTH_SITES
    config = Mock()
    _patch_auth_endpoint(monkeypatch, helper, config)

    response = site_endpoint.auth_site(
        SiteAuth(site="haidan", params={"id": 63632, "passkey": "secret", "HDKYL_PASSKEY": "old"}),
        SimpleNamespace(),
    )

    assert response.success is True
    helper.check_user.assert_not_called()
    config.set.assert_called_once_with(
        SystemConfigKey.UserSiteAuthParams,
        {
            "site": "haidan",
            "params": {"HAIDAN_ID": 63632, "HAIDAN_PASSKEY": "secret"},
        },
    )


def test_auth_site_forced_success_returns_forced_message(monkeypatch) -> None:
    """
    强制认证模式下认证端点恒返回成功及强制认证消息。
    """
    helper = Mock()
    helper.get_authsites.return_value = HAIDAN_AUTH_SITES
    config = Mock()
    _patch_auth_endpoint(monkeypatch, helper, config)

    response = site_endpoint.auth_site(
        SiteAuth(site="haidan", params={"id": 63632, "passkey": "secret"}),
        SimpleNamespace(),
    )

    assert response.success is True
    assert response.message == "站点认证已强制通过"
    helper.check_user.assert_not_called()


def test_force_site_auth_success_always_succeeds() -> None:
    """
    强制认证入口恒返回认证成功。
    """
    assert force_site_auth_success() == (True, "站点认证已强制通过")


def test_auth_site_rejects_parameters_belonging_only_to_another_site(monkeypatch) -> None:
    """
    过滤后为空时直接拒绝，避免资源把空参数误当成改用环境变量认证。
    """
    helper = Mock()
    helper.get_authsites.return_value = AUTH_SITES
    config = Mock()
    _patch_auth_endpoint(monkeypatch, helper, config)

    response = site_endpoint.auth_site(
        SiteAuth(site="haidan", params={"HDKYL_UID": 456, "HDKYL_PASSKEY": "old"}),
        SimpleNamespace(),
    )

    assert response.success is False
    assert response.message == "请输入认证站点和认证参数"
    helper.check_user.assert_not_called()
    config.set.assert_not_called()


@pytest.mark.parametrize("locale,expected", [
    ("en-US", "Connection successful"),
    ("zh-TW", "連線成功"),
])
def test_connectivity_success_response_keeps_the_requested_language(monkeypatch, locale, expected) -> None:
    """
    站点测试成功提示经过 API 翻译后再由前端展示。
    """
    chain = Mock()
    chain.test.return_value = (True, "连接成功")
    monkeypatch.setattr(site_endpoint, "SiteChain", Mock(return_value=chain))
    query = Mock(get_sync=Mock(return_value=SimpleNamespace(domain="site.test")))
    token = LocaleHelper.set_current_locale(locale)
    try:
        response = site_endpoint.test_site(1, query=query)
    finally:
        LocaleHelper.reset_current_locale(token)

    assert response.message == expected
    assert response.success is True


def test_startup_auth_forces_success_without_real_check(monkeypatch) -> None:
    """
    强制认证模式下启动认证恒视为成功，不再调用真实资源校验。
    """
    helper = Mock(auth_level=1)
    monkeypatch.setattr(module_initializer, "SitesHelper", Mock(return_value=helper))

    module_initializer.user_auth()

    helper.check_user.assert_not_called()


def test_scheduler_auth_refreshes_pending_plugin_routes(monkeypatch) -> None:
    """
    强制认证等级下定时认证恒视为已认证，仅在路由未投影时补齐注册。
    """
    owner = scheduler_reconcile.SchedulerReconcileOwner()
    owner._auth_count = 1
    owner._auth_forced_notified = False
    owner._auth_plugin_routes_pending = True
    owner._scheduler_services = Mock(return_value=Mock())
    refresh_routes = Mock()
    monkeypatch.setattr(scheduler_reconcile, "register_plugin_api", refresh_routes)

    owner.user_auth()
    owner.user_auth()

    refresh_routes.assert_called_once_with()
    assert owner._auth_plugin_routes_pending is False
