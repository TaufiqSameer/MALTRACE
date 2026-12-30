import pytest

from app.analyzers.android_entrypoint_catalog import (
    normalize_descriptor,
    is_entry_callback,
)


def test_descriptor_normalization():

    descriptor = "(I I Landroid/content/Intent;)V"

    assert normalize_descriptor(descriptor) == (
        "(IILandroid/content/Intent;)V"
    )


def test_activity_on_create():

    assert is_entry_callback(
        "activity",
        "onCreate",
        "(Landroid/os/Bundle;)V",
    )


def test_activity_on_activity_result_with_spaces():

    assert is_entry_callback(
        "activity",
        "onActivityResult",
        "(I I Landroid/content/Intent;)V",
    )


def test_activity_rejects_wrong_descriptor():

    assert not is_entry_callback(
        "activity",
        "onCreate",
        "()V",
    )


def test_activity_callback_not_accepted_for_service():

    assert not is_entry_callback(
        "service",
        "onResume",
        "()V",
    )


def test_service_on_start_command():

    assert is_entry_callback(
        "service",
        "onStartCommand",
        "(Landroid/content/Intent;II)I",
    )


def test_service_on_bind():

    assert is_entry_callback(
        "service",
        "onBind",
        "(Landroid/content/Intent;)Landroid/os/IBinder;",
    )


def test_receiver_on_receive():

    assert is_entry_callback(
        "receiver",
        "onReceive",
        "(Landroid/content/Context;Landroid/content/Intent;)V",
    )


def test_provider_on_create():

    assert is_entry_callback(
        "provider",
        "onCreate",
        "()Z",
    )


def test_provider_query():

    assert is_entry_callback(
        "provider",
        "query",
        "(Landroid/net/Uri;[Ljava/lang/String;"
        "Ljava/lang/String;[Ljava/lang/String;"
        "Ljava/lang/String;)Landroid/database/Cursor;",
    )


def test_application_on_create():

    assert is_entry_callback(
        "application",
        "onCreate",
        "()V",
    )


def test_unknown_component_is_rejected():

    assert not is_entry_callback(
        "unknown",
        "onCreate",
        "()V",
    )


def test_method_names_are_case_sensitive():

    assert not is_entry_callback(
        "activity",
        "OnCreate",
        "(Landroid/os/Bundle;)V",
    )