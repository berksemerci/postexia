use jni::{objects::JClass, sys::jint};

/// `PostexiaActivity.onTrimMemory`, with the device's API level.
#[unsafe(no_mangle)]
extern "system" fn Java_io_github_berksemerci_postexia_PostexiaActivity_nativeTrimMemory(
    _env: jni::JNIEnv,
    _class: JClass,
    level: jint,
    sdk: jint,
) {
    postexia::platform::trim_memory(level, sdk);
}
