def normalize_descriptor(descriptor: str) -> str:
    """Remove formatting whitespace from a DEX method descriptor."""
    return "".join(descriptor.split())


ACTIVITY_CALLBACKS = frozenset({

    ("onCreate", "(Landroid/os/Bundle;)V"),
    ("onStart", "()V"),
    ("onRestart", "()V"),
    ("onResume", "()V"),
    ("onPostResume", "()V"),
    ("onPause", "()V"),
    ("onStop", "()V"),
    ("onDestroy", "()V"),

    ("onNewIntent", "(Landroid/content/Intent;)V"),

    ("onActivityResult", "(IILandroid/content/Intent;)V"),

    (
        "onRequestPermissionsResult",
        "(I[Ljava/lang/String;[I)V",
    ),

    ("onSaveInstanceState", "(Landroid/os/Bundle;)V"),
    ("onRestoreInstanceState", "(Landroid/os/Bundle;)V"),

    ("onUserLeaveHint", "()V"),
    ("onBackPressed", "()V"),
})


SERVICE_CALLBACKS = frozenset({

    ("onCreate", "()V"),
    ("onStart", "(Landroid/content/Intent;I)V"),

    (
        "onStartCommand",
        "(Landroid/content/Intent;II)I",
    ),

    (
        "onBind",
        "(Landroid/content/Intent;)Landroid/os/IBinder;",
    ),

    ("onUnbind", "(Landroid/content/Intent;)Z"),
    ("onRebind", "(Landroid/content/Intent;)V"),
    ("onDestroy", "()V"),
    ("onTaskRemoved", "(Landroid/content/Intent;)V"),
})


RECEIVER_CALLBACKS = frozenset({

    (
        "onReceive",
        "(Landroid/content/Context;Landroid/content/Intent;)V",
    ),
})


PROVIDER_CALLBACKS = frozenset({

    ("onCreate", "()Z"),

    (
        "query",
        "(Landroid/net/Uri;[Ljava/lang/String;"
        "Ljava/lang/String;[Ljava/lang/String;"
        "Ljava/lang/String;)Landroid/database/Cursor;",
    ),

    (
        "insert",
        "(Landroid/net/Uri;"
        "Landroid/content/ContentValues;)Landroid/net/Uri;",
    ),

    (
        "update",
        "(Landroid/net/Uri;Landroid/content/ContentValues;"
        "Ljava/lang/String;[Ljava/lang/String;)I",
    ),

    (
        "delete",
        "(Landroid/net/Uri;Ljava/lang/String;"
        "[Ljava/lang/String;)I",
    ),

    ("getType", "(Landroid/net/Uri;)Ljava/lang/String;"),

    (
        "openFile",
        "(Landroid/net/Uri;Ljava/lang/String;)"
        "Landroid/os/ParcelFileDescriptor;",
    ),

    (
        "openAssetFile",
        "(Landroid/net/Uri;Ljava/lang/String;)"
        "Landroid/content/res/AssetFileDescriptor;",
    ),

    (
        "call",
        "(Ljava/lang/String;Ljava/lang/String;"
        "Landroid/os/Bundle;)Landroid/os/Bundle;",
    ),
})


APPLICATION_CALLBACKS = frozenset({

    ("onCreate", "()V"),
    ("onTerminate", "()V"),
    ("onLowMemory", "()V"),
    ("onTrimMemory", "(I)V"),

    (
        "onConfigurationChanged",
        "(Landroid/content/res/Configuration;)V",
    ),
})


COMPONENT_CALLBACKS = {
    "activity": ACTIVITY_CALLBACKS,
    "service": SERVICE_CALLBACKS,
    "receiver": RECEIVER_CALLBACKS,
    "provider": PROVIDER_CALLBACKS,
    "application": APPLICATION_CALLBACKS,
}


def is_entry_callback(
    component_type: str,
    method_name: str,
    descriptor: str,
) -> bool:

    callbacks = COMPONENT_CALLBACKS.get(component_type)

    if callbacks is None:
        return False

    signature = (
        method_name,
        normalize_descriptor(descriptor),
    )

    return signature in callbacks