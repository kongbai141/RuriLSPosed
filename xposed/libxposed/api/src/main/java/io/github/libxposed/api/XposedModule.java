package io.github.libxposed.api;

import androidx.annotation.NonNull;

/**
 * Super class which all Xposed module entry classes should extend.<br/>
 * Supports both libxposed API 101+ default constructor and API 100 two-argument constructor.
 */
@SuppressWarnings("unused")
public abstract class XposedModule extends XposedInterfaceWrapper implements XposedModuleInterface {

    public XposedModule() {
        super();
    }

    protected XposedModule(@NonNull XposedInterface base, @NonNull ModuleLoadedParam param) {
        super();
        attachFramework(base, () -> {});
    }
}
