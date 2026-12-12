"""Deterministic scheduling of crawler-dependent discovery engines."""

from scanner.scanner_core import build_post_crawl_module_schedule, POST_CRAWL_MODULE_ORDER


class DeepDiscoveryModule: pass
class DirectoryBruteforceModule: pass
class APIDiscoveryModule: pass
class UniversalApplicationSurfaceModule: pass
class ParameterMiningModule: pass
class AdaptiveBehaviorModule: pass
class SecurityHeadersModule: pass


def _classes():
    return {
        cls.__name__: cls
        for cls in (
            DeepDiscoveryModule,
            DirectoryBruteforceModule,
            APIDiscoveryModule,
            UniversalApplicationSurfaceModule,
            ParameterMiningModule,
            AdaptiveBehaviorModule,
            SecurityHeadersModule,
        )
    }


def test_crawler_dependent_modules_are_extracted_into_a_stable_post_crawl_order():
    active = [
        ParameterMiningModule,
        AdaptiveBehaviorModule,
        APIDiscoveryModule,
        DeepDiscoveryModule,
        SecurityHeadersModule,
        DirectoryBruteforceModule,
    ]

    remaining, post_crawl = build_post_crawl_module_schedule(
        active, _classes(), {"universal_surface_discovery": True}
    )

    assert [item.__name__ for item in post_crawl] == list(POST_CRAWL_MODULE_ORDER)
    assert post_crawl.index(APIDiscoveryModule) < post_crawl.index(DirectoryBruteforceModule)
    assert remaining == [AdaptiveBehaviorModule, SecurityHeadersModule]
    assert len(post_crawl) == len(set(post_crawl))
    assert not set(remaining).intersection(post_crawl)


def test_post_crawl_schedule_only_adds_default_surface_mapper_when_enabled():
    active = [AdaptiveBehaviorModule, ParameterMiningModule]

    remaining, post_crawl = build_post_crawl_module_schedule(
        active, _classes(), {"universal_surface_discovery": False}
    )

    assert post_crawl == [ParameterMiningModule]
    assert remaining == [AdaptiveBehaviorModule]


def test_post_crawl_schedule_preserves_unrelated_modules_and_selected_surface_mapper():
    active = [
        SecurityHeadersModule,
        UniversalApplicationSurfaceModule,
        AdaptiveBehaviorModule,
    ]

    remaining, post_crawl = build_post_crawl_module_schedule(
        active, _classes(), {"universal_surface_discovery": False}
    )

    assert post_crawl == [UniversalApplicationSurfaceModule]
    assert remaining == [SecurityHeadersModule, AdaptiveBehaviorModule]


def test_unknown_optional_discovery_engines_do_not_break_schedule():
    remaining, post_crawl = build_post_crawl_module_schedule(
        [AdaptiveBehaviorModule],
        {"AdaptiveBehaviorModule": AdaptiveBehaviorModule},
        {"universal_surface_discovery": True},
    )

    assert remaining == [AdaptiveBehaviorModule]
    assert post_crawl == []
