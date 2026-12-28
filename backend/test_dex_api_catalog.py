from app.analyzers.dex_api_catalog import (
    API_CATALOG,
    find_api_rules,
)


def test_catalog_contains_rules():

    assert len(API_CATALOG) > 0


def test_sms_rule():

    rules = find_api_rules(
        "Landroid/telephony/SmsManager;",
        "sendTextMessage",
    )

    assert len(rules) == 1
    assert rules[0].category == "sensitive_api_reference"
    assert rules[0].group == "sms"


def test_dex_class_loader_rule():

    rules = find_api_rules(
        "Ldalvik/system/DexClassLoader;",
        "<init>",
    )

    assert len(rules) == 1
    assert rules[0].category == "dynamic_code_loading"


def test_classloader_lookup_is_not_dynamic_loading():

    rules = find_api_rules(
        "Ljava/lang/ClassLoader;",
        "loadClass",
    )

    assert len(rules) == 1
    assert rules[0].category == "class_lookup_reference"


def test_reflection_rule():

    rules = find_api_rules(
        "Ljava/lang/reflect/Method;",
        "invoke",
    )

    assert len(rules) == 1
    assert rules[0].category == "reflection_usage"


def test_process_execution_rule():

    rules = find_api_rules(
        "Ljava/lang/Runtime;",
        "exec",
    )

    assert len(rules) == 1
    assert rules[0].category == "process_execution"


def test_crypto_rule():

    rules = find_api_rules(
        "Ljavax/crypto/Cipher;",
        "getInstance",
    )

    assert len(rules) == 1
    assert rules[0].category == "crypto_usage"


def test_network_rule():

    rules = find_api_rules(
        "Ljava/net/URL;",
        "openConnection",
    )

    assert len(rules) == 1
    assert rules[0].category == "network_api_usage"


def test_unknown_api_returns_no_rules():

    rules = find_api_rules(
        "Lcom/example/Unknown;",
        "doSomething",
    )

    assert rules == ()


def test_every_rule_has_limitations():

    for rule in API_CATALOG:
        assert rule.limitations