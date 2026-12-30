#include "legacy_vmm.h"

#include <string.h>

/* From liukaixiang817/Henge's codex/icloud-macos15-26-27 (7fbc865), measured on Apple's ARM64_VMAPPLE
   restore kernels. The handler's instruction shape AND the kernel's exact Darwin version are both
   required, and the vmm-present key string is resolved from the code itself, so a different kernel,
   a different build of these releases, or an unrelated sysctl handler is left alone. */

int hv_legacy_vmm_match(const uint8_t *code, size_t size) {
    static const uint32_t shape[] = {
        0xd503237f, 0xd100c3ff, 0xa9014ff4, 0xa9027bfd, 0x910083fd,
        0xaa0303f3, 0xb9000fff, 0, 0, 0x910033e1, 0x52800082, 0,
        0xb9400fe8, 0x7100011f, 0x1a9f07e8, 0xb9000fe8, 0xf9401668,
        0x910033e1, 0xaa1303e0, 0x52800082, 0xd28d04f1, 0xd73f0911,
        0xa9427bfd, 0xa9414ff4, 0x9100c3ff, 0xd65f0fff,
    };
    if (!code || size < sizeof shape) return 0;
    for (size_t i = 0; i < sizeof shape / sizeof *shape; i++) {
        uint32_t op;
        memcpy(&op, code + 4 * i, 4);
        if (shape[i] && op != shape[i]) return 0;
        if (i == 7 && (op & 0x9f00001f) != 0x90000000) return 0; /* ADRP x0 */
        if (i == 8 && (op & 0xffc003ff) != 0x91000000) return 0; /* ADD x0, x0 */
        if (i == 11 && (op & 0xfc000000) != 0x94000000) return 0; /* BL */
    }
    return 1;
}

/* proc's adjacent command_t[17] and proc_name_t[33] fields at the measured kernel profile's offset.
   Unknown layouts and processes are refused, and the caller keeps the truthful answer. */
int hv_legacy_vmm_process_name_at(const uint8_t *proc, size_t size, size_t off, char name[33]) {
    if (!proc || !name || off > size || size - off < 17u + 33u) return 0;
    const uint8_t *comm = proc + off, *full = comm + 17;
    const uint8_t *ce = memchr(comm, 0, 17);
    if (!ce || ce == comm) return 0;
    for (const uint8_t *q = ce; q < comm + 17; q++)
        if (*q) return 0; /* command_t is zero filled after its string */
    size_t cn = (size_t)(ce - comm);
    const uint8_t *fe = memchr(full, 0, 33);
    if (!fe || fe == full) return 0;
    for (const uint8_t *q = fe; q < full + 33; q++)
        if (*q) return 0; /* proc_name_t is zero filled after its string */
    size_t n = (size_t)(fe - full), short_n = n < 16 ? n : 16;
    if (cn != short_n) return 0; /* command_t keeps exactly the first 16 bytes of the name */
    if (memcmp(comm, full, cn)) return 0;
    for (size_t i = 0; i < n; i++)
        if (!((full[i] >= 'A' && full[i] <= 'Z') || (full[i] >= 'a' && full[i] <= 'z') ||
              (full[i] >= '0' && full[i] <= '9') || full[i] == ' ' || full[i] == '.' ||
              full[i] == '-' || full[i] == '_'))
            return 0;
    memcpy(name, full, n + 1);
    return 1;
}

int hv_legacy_vmm_find_comm(const uint8_t *proc, size_t size, size_t *off, char name[33]) {
    if (!proc || !name || !off || size < 17u + 33u) return 0;
    for (size_t at = 0; at + 17u + 33u <= size; at++) {
        if (proc[at] == 0) continue;
        if (hv_legacy_vmm_process_name_at(proc, size, at, name)) {
            *off = at;
            return 1;
        }
    }
    return 0;
}

/* The processes that choose an identity route for Apple's account and cloud services. Display,
   Bluetooth, kernel and software-update callers keep the virtual machine's own answer. */
static const char *const allowed_names[] = {"sysctl", "henge-adi-probe", "akd", "adid",
    "accountsd", "appleaccountd", "amsaccountsd", "storeaccountd", "System Settings",
    "AppleIDSettings", "AKFollowUpExtension", "AAUIFollowUpExtension",
    "AAUIFollowUpExtension_macOS", "iCloudNotificationAgent", "AppSSODaemon",
    "AuthenticationServicesAgent", "identityservicesd", "apsd",
    /* Purchase and device-activation helpers also choose an identity route. */
    "App Store", "appstoreagent", "storekitd", "storedownloadd", "storeassetd",
    "storeuid", "commerce", "mobileactivationd", "fairplaydeviceidentityd",
    "Messages", "FaceTime", "imagent", "IMDPersistenceAgent", "imtransferagent",
    /* Cloud data, Find My, and encrypted-account services. */
    "cloudd", "bird", "CloudKeychainProxy", "TrustedPeersHelper", "securityd",
    "cdpd", "secd", "Passwords", "com.apple.sbd", "dataaccessd",
    "FindMy", "findmydeviced", "fmfd", "searchpartyd",
    "contactsd", "remindd", "CalendarAgent", "Notes", "cloudphotod", "photolibraryd",
    /* Apple Music, TV, Podcasts and Books: sign-in and DRM playback. */
    "Music", "TV", "Podcasts", "iTunes", "Books", "MusicUI", "AMPLibraryAgent"};

static const char *allowed_match(const char *name) {
    if (!name) return NULL;
    for (size_t i = 0; i < sizeof allowed_names / sizeof *allowed_names; i++)
        if (!strcmp(name, allowed_names[i])) return allowed_names[i];
    return NULL;
}

int hv_legacy_vmm_name_allowed(const char *name) {
    return allowed_match(name) != NULL;
}

int hv_legacy_vmm_process(const uint8_t *proc, size_t size, const char **name) {
    return hv_legacy_vmm_process_at(proc, size, HV_LEGACY_PROC_COMM, name);
}

int hv_legacy_vmm_process_at(const uint8_t *proc, size_t size, size_t off, const char **name) {
    if (name) *name = NULL;
    char process[33];
    if (!hv_legacy_vmm_process_name_at(proc, size, off, process)) return 0;
    const char *match = allowed_match(process);
    if (!match) return 0;
    if (name) *name = match;
    return 1;
}
