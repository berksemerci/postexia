use jni::{objects::JClass, sys::jint};

/// `PostexaActivity.onTrimMemory`, with the device's API level.
#[unsafe(no_mangle)]
extern "system" fn Java_io_github_berksemerci_postexa_PostexaActivity_nativeTrimMemory(
    _env: jni::JNIEnv,
    _class: JClass,
    level: jint,
    sdk: jint,
) {
    postexa::platform::trim_memory(level, sdk);
}
