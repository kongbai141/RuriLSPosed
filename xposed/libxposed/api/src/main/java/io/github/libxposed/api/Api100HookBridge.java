package io.github.libxposed.api;

import androidx.annotation.NonNull;

import java.lang.reflect.Executable;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.List;

import io.github.libxposed.api.annotations.AfterInvocation;
import io.github.libxposed.api.annotations.BeforeInvocation;
import io.github.libxposed.api.error.HookFailedError;

final class Api100HookBridge {

    private Api100HookBridge() {
    }

    @NonNull
    static <T extends Executable> XposedInterface.MethodUnhooker<T> hookLegacyApi100(
            @NonNull XposedInterface api,
            @NonNull T origin,
            int priority,
            @NonNull Class<? extends XposedInterface.Hooker> hookerClass) {
        Method beforeTmp = null;
        Method afterTmp = null;
        for (Method m : hookerClass.getDeclaredMethods()) {
            if (!Modifier.isStatic(m.getModifiers())) {
                continue;
            }
            if (m.isAnnotationPresent(BeforeInvocation.class) || "beforeInvocation".equals(m.getName())) {
                m.setAccessible(true);
                beforeTmp = m;
            } else if (m.isAnnotationPresent(AfterInvocation.class) || "afterInvocation".equals(m.getName())) {
                m.setAccessible(true);
                afterTmp = m;
            }
        }
        if (beforeTmp == null && afterTmp == null) {
            throw new HookFailedError("API 100 hooker " + hookerClass.getName() +
                    " defines neither beforeInvocation nor afterInvocation");
        }
        final Method beforeMethod = beforeTmp;
        final Method afterMethod = afterTmp;

        final XposedInterface.HookHandle handle = api.hook(origin)
                .setPriority(priority)
                .intercept(chain -> {
                    final List<Object> argList = chain.getArgs();
                    final Object[] args = argList.toArray(new Object[0]);
                    final CallbackState state = new CallbackState(chain.getExecutable(), chain.getThisObject(), args);
                    Object contextObj = null;

                    if (beforeMethod != null) {
                        try {
                            if (beforeMethod.getParameterCount() == 1) {
                                contextObj = beforeMethod.invoke(null, state);
                            } else {
                                contextObj = beforeMethod.invoke(null);
                            }
                        } catch (InvocationTargetException e) {
                            throw e.getTargetException();
                        }
                    }

                    if (!state.skipped) {
                        try {
                            Object res = (state.thisObj != null && state.thisObj != chain.getThisObject())
                                    ? chain.proceedWith(state.thisObj, state.args)
                                    : chain.proceed(state.args);
                            state.result = res;
                        } catch (Throwable t) {
                            state.throwable = t;
                        }
                    }

                    if (afterMethod != null) {
                        try {
                            int pc = afterMethod.getParameterCount();
                            if (pc == 2) {
                                afterMethod.invoke(null, state, contextObj);
                            } else if (pc == 1) {
                                afterMethod.invoke(null, state);
                            } else {
                                afterMethod.invoke(null);
                            }
                        } catch (InvocationTargetException e) {
                            throw e.getTargetException();
                        }
                    }

                    if (state.throwable != null) {
                        throw state.throwable;
                    }
                    return state.result;
                });

        return new XposedInterface.MethodUnhooker<T>() {
            @NonNull
            @Override
            public T getOrigin() {
                return origin;
            }

            @Override
            public void unhook() {
                handle.unhook();
            }
        };
    }

    private static final class CallbackState
            implements XposedInterface.BeforeHookCallback, XposedInterface.AfterHookCallback {
        final Executable member;
        Object thisObj;
        final Object[] args;
        Object result;
        Throwable throwable;
        boolean skipped;

        CallbackState(Executable member, Object thisObj, Object[] args) {
            this.member = member;
            this.thisObj = thisObj;
            this.args = args;
        }

        @NonNull
        @Override
        public Executable getMember() {
            return member;
        }

        @Override
        public Object getThisObject() {
            return thisObj;
        }

        @NonNull
        @Override
        public Object[] getArgs() {
            return args;
        }

        @Override
        public void returnAndSkip(Object result) {
            this.result = result;
            this.throwable = null;
            this.skipped = true;
        }

        @Override
        public void throwAndSkip(Throwable throwable) {
            this.throwable = throwable;
            this.result = null;
            this.skipped = true;
        }

        @Override
        public Object getResult() {
            return result;
        }

        @Override
        public Throwable getThrowable() {
            return throwable;
        }

        @Override
        public boolean isSkipped() {
            return skipped;
        }

        @Override
        public void setResult(Object result) {
            this.result = result;
            this.throwable = null;
        }

        @Override
        public void setThrowable(Throwable throwable) {
            this.throwable = throwable;
            this.result = null;
        }
    }
}
