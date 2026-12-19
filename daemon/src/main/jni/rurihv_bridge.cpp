#include <jni.h>
#include <sys/prctl.h>
#include <unistd.h>

#include <cstring>
#include <fstream>
#include <vector>

#include "logging.h"
#include "ruri_lsposed_uapi.h"

namespace {

class ScopedRootEuid {
public:
    ScopedRootEuid() : prev_euid_(geteuid()) {
        if (prev_euid_ != 0) {
            (void)seteuid(0);
        }
    }
    ~ScopedRootEuid() {
        if (prev_euid_ != 0) {
            (void)seteuid(prev_euid_);
        }
    }

private:
    uid_t prev_euid_;
};

int FindLoadedEl2ModId() {
    ScopedRootEuid root_guard;
    rurihv_el2_mod_info mods[RURIHV_MAX_EL2_MODS]{};
    long count = prctl(static_cast<int>(RURIHV_PRCTL_OPTION),
                       static_cast<unsigned long>(RURIHV_PR_EL2_LSMOD),
                       reinterpret_cast<unsigned long>(mods),
                       static_cast<unsigned long>(RURIHV_MAX_EL2_MODS),
                       0UL);
    if (count <= 0) {
        return 0;
    }
    for (long i = 0; i < count && i < static_cast<long>(RURIHV_MAX_EL2_MODS); ++i) {
        if (std::strncmp(mods[i].mod_name, "ruri_lsposed", sizeof(mods[i].mod_name)) == 0) {
            return static_cast<int>(mods[i].mod_id);
        }
    }
    return 0;
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL
Java_org_matrix_vector_daemon_env_RuriHvBridge_ensureEl2ModuleNative(JNIEnv *env,
                                                                     jobject /*thiz*/,
                                                                     jstring ko_path_jstr) {
    ScopedRootEuid root_guard;
    int existing = FindLoadedEl2ModId();
    if (existing > 0) {
        return existing;
    }
    if (!ko_path_jstr) {
        return -1;
    }
    const char *ko_path = env->GetStringUTFChars(ko_path_jstr, nullptr);
    if (!ko_path) {
        return -1;
    }

    std::ifstream ifs(ko_path, std::ios::binary | std::ios::ate);
    env->ReleaseStringUTFChars(ko_path_jstr, ko_path);
    if (!ifs.is_open()) {
        return -2;
    }
    const auto sz = ifs.tellg();
    if (sz <= 0 || sz > (1024 * 1024)) {
        return -22;
    }
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    ifs.seekg(0, std::ios::beg);
    if (!ifs.read(reinterpret_cast<char *>(buf.data()), sz)) {
        return -5;
    }

    rurihv_el2_insmod_req req{};
    req.image_user_ptr = reinterpret_cast<uint64_t>(buf.data());
    req.image_size = static_cast<uint64_t>(buf.size());
    std::snprintf(req.mod_name, sizeof(req.mod_name), "ruri_lsposed");

    long rc = prctl(static_cast<int>(RURIHV_PRCTL_OPTION),
                    static_cast<unsigned long>(RURIHV_PR_EL2_INSMOD),
                    reinterpret_cast<unsigned long>(&req),
                    0UL,
                    0UL);
    if (rc < 0) {
        LOGW("RuriHV EL2 module load returned %ld (%s)", rc, req.out_err_msg);
        return static_cast<jint>(rc);
    }
    return static_cast<jint>(req.out_mod_id);
}

extern "C" JNIEXPORT jint JNICALL
Java_org_matrix_vector_daemon_env_RuriHvBridge_syncScopedUidsNative(JNIEnv *env,
                                                                    jobject /*thiz*/,
                                                                    jintArray uids_arr) {
    ScopedRootEuid root_guard;
    int mod_id = FindLoadedEl2ModId();
    if (mod_id <= 0) {
        return -19;
    }
    jsize len = uids_arr ? env->GetArrayLength(uids_arr) : 0;
    if (len < 0) {
        len = 0;
    }
    if (len > static_cast<jsize>(RURI_LSP_MAX_SCOPED_UIDS)) {
        len = static_cast<jsize>(RURI_LSP_MAX_SCOPED_UIDS);
    }

    std::vector<uint32_t> uids(static_cast<size_t>(len));
    if (len > 0) {
        jint *elems = env->GetIntArrayElements(uids_arr, nullptr);
        if (!elems) {
            return -12;
        }
        for (jsize i = 0; i < len; ++i) {
            uids[static_cast<size_t>(i)] = static_cast<uint32_t>(elems[i]);
        }
        env->ReleaseIntArrayElements(uids_arr, elems, JNI_ABORT);
    }

    rurihv_el2_mod_call call{};
    call.mod_id = static_cast<uint32_t>(mod_id);
    call.cmd = RURI_LSP_CMD_SYNC_UIDS;
    call.args[0] = static_cast<uint64_t>(len);
    call.aux_user_ptr = len > 0 ? reinterpret_cast<uint64_t>(uids.data()) : 0ULL;
    call.aux_len = static_cast<uint32_t>(len * sizeof(uint32_t));
    call.aux_flags = len > 0 ? RURIHV_AUX_IN : RURIHV_AUX_NONE;

    long rc = prctl(static_cast<int>(RURIHV_PRCTL_OPTION),
                    static_cast<unsigned long>(RURIHV_PR_EL2_MOD_CALL),
                    reinterpret_cast<unsigned long>(&call),
                    0UL,
                    0UL);
    if (rc < 0) {
        return static_cast<jint>(rc);
    }
    return static_cast<jint>(call.status);
}
