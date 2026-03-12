#include <jni.h>
#include <string>
#include <android/log.h>

#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/des.h>
#include <algorithm>
#include <thread>

#define LOG_TAG "fclient_ndk"
#define LOG_I(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOG_E(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#define LOG_D(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)
#define LOG_W(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)

#define SLOG_INFO(...) LOG_I("[spdlog] " __VA_ARGS__)
#define SLOG_ERROR(...) LOG_E("[spdlog] " __VA_ARGS__)


mbedtls_entropy_context entropy;
mbedtls_ctr_drbg_context ctr_drbg;
const char *personalization = "fclient-sample-app";


JavaVM* gJvm = nullptr;


JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* pjvm, void* reserved) {
    LOG_I("=== JNI_OnLoad called ===");
    gJvm = pjvm;
    LOG_I("JavaVM saved, returning JNI_VERSION_1_6");
    return JNI_VERSION_1_6;
}


JNIEnv* getEnv(bool& detach) {
    LOG_D("getEnv: trying to get JNIEnv for thread");
    JNIEnv* env = nullptr;
    int status = gJvm->GetEnv((void**)&env, JNI_VERSION_1_6);
    detach = false;

    if (status == JNI_EDETACHED) {
        LOG_D("getEnv: thread not attached, attaching now");
        status = gJvm->AttachCurrentThread(&env, nullptr);
        if (status < 0) {
            LOG_E("getEnv: AttachCurrentThread failed with status %d", status);
            return nullptr;
        }
        detach = true;
        LOG_D("getEnv: thread attached successfully");
    } else if (status == JNI_OK) {
        LOG_D("getEnv: JNIEnv already available");
    } else {
        LOG_E("getEnv: GetEnv failed with status %d", status);
        return nullptr;
    }
    return env;
}


void releaseEnv(bool detach, JNIEnv* env) {
    if (detach && (gJvm != nullptr)) {
        LOG_D("releaseEnv: detaching thread from JVM");
        gJvm->DetachCurrentThread();
    }
}


extern "C" JNIEXPORT jint JNICALL
Java_ru_iu3_fclient_MainActivity_initRng(JNIEnv *env, jclass clazz) {
    LOG_I("=== initRng called ===");

    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

    int result = mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                                       (const unsigned char *) personalization,
                                       strlen(personalization));

    if (result == 0) {
        LOG_I("initRng: SUCCESS");
    } else {
        LOG_E("initRng: FAILED with code %d", result);
    }
    return result;
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_ru_iu3_fclient_MainActivity_randomBytes(JNIEnv *env, jclass, jint no) {
    LOG_D("randomBytes: requesting %d bytes", no);

    uint8_t * buf = new uint8_t [no];
    mbedtls_ctr_drbg_random(&ctr_drbg, buf, no);

    jbyteArray rnd = env->NewByteArray(no);
    env->SetByteArrayRegion(rnd, 0, no, (jbyte *)buf);

    delete[] buf;
    LOG_D("randomBytes: returning %d bytes", no);
    return rnd;
}


extern "C" JNIEXPORT jbyteArray JNICALL
Java_ru_iu3_fclient_MainActivity_encrypt(JNIEnv *env, jclass, jbyteArray key, jbyteArray data) {
    LOG_D("encrypt: key_size=%d, data_size=%d",
          env->GetArrayLength(key), env->GetArrayLength(data));

    jsize ksz = env->GetArrayLength(key);
    jsize dsz = env->GetArrayLength(data);
    if ((ksz != 16) || (dsz <= 0)) {
        LOG_E("encrypt: invalid key or data size");
        return env->NewByteArray(0);
    }

    mbedtls_des3_context ctx;
    mbedtls_des3_init(&ctx);
    jbyte * pkey = env->GetByteArrayElements(key, 0);

    int rst = dsz % 8;
    int sz = dsz + 8 - rst;
    uint8_t * buf = new uint8_t[sz];
    for (int i = 7; i > rst; i--) buf[dsz + i] = rst;
    jbyte * pdata = env->GetByteArrayElements(data, 0);
    std::copy(pdata, pdata + dsz, buf);

    mbedtls_des3_set2key_enc(&ctx, (uint8_t *)pkey);
    int cn = sz / 8;
    for (int i = 0; i < cn; i++)
        mbedtls_des3_crypt_ecb(&ctx, buf + i*8, buf + i*8);

    jbyteArray dout = env->NewByteArray(sz);
    env->SetByteArrayRegion(dout, 0, sz, (jbyte *)buf);

    delete[] buf;
    env->ReleaseByteArrayElements(key, pkey, 0);
    env->ReleaseByteArrayElements(data, pdata, 0);
    mbedtls_des3_free(&ctx);

    LOG_D("encrypt: returning %d encrypted bytes", sz);
    return dout;
}

// === 3DES Decrypt ===
extern "C" JNIEXPORT jbyteArray JNICALL
Java_ru_iu3_fclient_MainActivity_decrypt(JNIEnv *env, jclass, jbyteArray key, jbyteArray data) {
    LOG_D("decrypt: key_size=%d, data_size=%d",
          env->GetArrayLength(key), env->GetArrayLength(data));

    jsize ksz = env->GetArrayLength(key);
    jsize dsz = env->GetArrayLength(data);
    if ((ksz != 16) || (dsz <= 0) || ((dsz % 8) != 0)) {
        LOG_E("decrypt: invalid key or data size");
        return env->NewByteArray(0);
    }

    mbedtls_des3_context ctx;
    mbedtls_des3_init(&ctx);
    jbyte * pkey = env->GetByteArrayElements(key, 0);
    uint8_t * buf = new uint8_t[dsz];
    jbyte * pdata = env->GetByteArrayElements(data, 0);
    std::copy(pdata, pdata + dsz, buf);

    mbedtls_des3_set2key_dec(&ctx, (uint8_t *)pkey);
    int cn = dsz / 8;
    for (int i = 0; i < cn; i++)
        mbedtls_des3_crypt_ecb(&ctx, buf + i*8, buf + i*8);

    int sz = dsz - 8 + buf[dsz-1];
    jbyteArray dout = env->NewByteArray(sz);
    env->SetByteArrayRegion(dout, 0, sz, (jbyte *)buf);

    delete[] buf;
    env->ReleaseByteArrayElements(key, pkey, 0);
    env->ReleaseByteArrayElements(data, pdata, 0);
    mbedtls_des3_free(&ctx);

    LOG_D("decrypt: returning %d decrypted bytes", sz);
    return dout;
}


extern "C"
JNIEXPORT jboolean JNICALL
Java_ru_iu3_fclient_MainActivity_transaction(JNIEnv *xenv, jobject xthiz, jbyteArray xtrd) {
    LOG_I("=== transaction START ===");

    // Создаём глобальные ссылки
    jobject thiz = xenv->NewGlobalRef(xthiz);
    jbyteArray trd = (jbyteArray)xenv->NewGlobalRef(xtrd);
    LOG_D("transaction: global refs created");

    // Запускаем фоновый поток
    std::thread t([thiz, trd] {
        LOG_D("transaction[thread]: started");

        bool detach = false;
        JNIEnv *env = getEnv(detach);
        if (env == nullptr) {
            LOG_E("transaction[thread]: getEnv failed");
            return;
        }
        LOG_D("transaction[thread]: JNIEnv obtained");

        // Получаем класс и метод enterPin
        jclass cls = env->GetObjectClass(thiz);
        jmethodID id = env->GetMethodID(cls, "enterPin", "(ILjava/lang/String;)Ljava/lang/String;");
        if (id == nullptr) {
            LOG_E("transaction[thread]: enterPin method not found!");
            return;
        }
        LOG_D("transaction[thread]: enterPin method found");

        // Парсим TRD
        uint8_t* p = (uint8_t*)env->GetByteArrayElements(trd, 0);
        jsize sz = env->GetArrayLength(trd);
        LOG_D("transaction[thread]: TRD size=%d", sz);

        if ((sz != 9) || (p[0] != 0x9F) || (p[1] != 0x02) || (p[2] != 0x06)) {
            LOG_E("transaction[thread]: invalid TRD format");
            env->ReleaseByteArrayElements(trd, (jbyte *)p, 0);
            releaseEnv(detach, env);
            return;
        }
        LOG_D("transaction[thread]: TRD format OK");


        char buf[13];
        for (int i = 0; i < 6; i++) {
            uint8_t n = *(p + 3 + i);
            buf[i*2] = ((n & 0xF0) >> 4) + '0';
            buf[i*2 + 1] = (n & 0x0F) + '0';
        }
        buf[12] = 0x00;
        jstring jamount = env->NewStringUTF(buf);
        LOG_I("transaction[thread]: amount = %s", buf);

        // Цикл попыток
        int ptc = 3;
        LOG_I("transaction[thread]: starting PIN input loop, attempts=%d", ptc);

        while (ptc > 0) {
            LOG_D("transaction[thread]: attempt %d, calling enterPin", 4-ptc);

            jstring pin = (jstring) env->CallObjectMethod(thiz, id, ptc, jamount);
            if (pin != nullptr) {
                const char * utf = env->GetStringUTFChars(pin, nullptr);
                LOG_D("transaction[thread]: received PIN input (length=%d)", utf ? strlen(utf) : 0);

                if ((utf != nullptr) && (strcmp(utf, "1234") == 0)) {
                    LOG_I("transaction[thread]: PIN CORRECT!");
                    env->ReleaseStringUTFChars(pin, utf);
                    env->DeleteLocalRef(pin);
                    break;
                }
                LOG_W("transaction[thread]: PIN incorrect, attempts left: %d", ptc-1);
                env->ReleaseStringUTFChars(pin, utf);
                env->DeleteLocalRef(pin);
            }
            ptc--;
        }


        jmethodID resultId = env->GetMethodID(cls, "transactionResult", "(Z)V");
        if (resultId != nullptr) {
            LOG_I("transaction[thread]: calling transactionResult(%s)", (ptc > 0) ? "true" : "false");
            env->CallVoidMethod(thiz, resultId, (jboolean)(ptc > 0));
        }


        env->ReleaseByteArrayElements(trd, (jbyte *)p, 0);
        env->DeleteLocalRef(jamount);
        env->DeleteGlobalRef(thiz);
        env->DeleteGlobalRef(trd);
        releaseEnv(detach, env);
        LOG_D("transaction[thread]: cleanup complete");
    });

    t.detach();
    LOG_I("=== transaction END (thread detached) ===");
    return JNI_TRUE;
}


extern "C" JNIEXPORT jstring JNICALL
Java_ru_iu3_fclient_MainActivity_stringFromJNI(JNIEnv* env, jobject /* this */) {
    LOG_I("=== stringFromJNI CALLED ===");  // ← СИСТЕМНЫЙ ЛОГ (ГАРАНТИРОВАННО РАБОТАЕТ)

    std::string hello = "Hello from C++";


    LOG_I("Hello from c++ %d", 2026);
    LOG_I("Returning string: %s", hello.c_str());


    SLOG_INFO("Hello from spdlog {}", 2026);  // ← Будет видно как "[spdlog] Hello from spdlog 2026"



    LOG_I("=== stringFromJNI COMPLETE ===");
    return env->NewStringUTF(hello.c_str());
}