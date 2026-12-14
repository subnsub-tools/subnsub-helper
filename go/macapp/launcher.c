// The program of "SUB&SUB Helper", the app the helper is listed under on a Mac.
//
// System Settings shows a background program with a name and an icon only
// where it belongs to an app: one that launchd's plist names
// (AssociatedBundleIdentifiers) and that is signed by the same team as the
// program launchd starts (Apple: "Updating helper executables from earlier
// versions of macOS"). subnsub-helper is one file, signed with a certificate
// of its own (sign-darwin.sh) so that the access a Mac gave it outlives every
// update, and has neither. So launchd starts this program instead, which is
// signed with SUB&SUB LLC's Developer ID, sits in an app with the company's
// mark on it, and does nothing but become subnsub-helper: the process, its
// pid and its arguments are then the helper's own.
//
//   subnsub-helper-app [-own] /path/to/subnsub-helper connect …
//   subnsub-helper-app -check /path/to/subnsub-helper
//   subnsub-helper-app -register
//
// -own      the helper answers for itself when macOS asks whether a program
//           may read a folder: what a Mac allowed subnsub-helper before this
//           app existed stays allowed. Without it the app answers, and the
//           lists in Privacy & Security show its name and icon.
// -check    says whether that file would be started, and starts nothing.
// -register tells macOS where this app is.
//
// It starts nothing but the helper SUB&SUB signed: an app with the company's
// name on it must not be a way to run something else under that name.

#include <CoreFoundation/CoreFoundation.h>
#include <CoreServices/CoreServices.h>
#include <Security/Security.h>
#include <dlfcn.h>
#include <errno.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern char **environ;

// What sign-darwin.sh signs every release as.
#define HELPER "identifier \"com.subnsub.helper\" and certificate root = H\"48400064df8062436ac6e9db1091d76aff6509a4\""

static OSStatus ours(const char *path) {
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, (CFIndex)strlen(path), false);
    if (!url) return errSecParam;
    SecStaticCodeRef code = NULL;
    SecRequirementRef want = NULL;
    OSStatus s = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
    if (s == errSecSuccess) s = SecRequirementCreateWithString(CFSTR(HELPER), kSecCSDefaultFlags, &want);
    if (s == errSecSuccess) s = SecStaticCodeCheckValidity(code, kSecCSStrictValidate | kSecCSNoNetworkAccess, want);
    if (want) CFRelease(want);
    if (code) CFRelease(code);
    CFRelease(url);
    return s;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "-register")) {
        CFURLRef app = CFBundleCopyBundleURL(CFBundleGetMainBundle());
        OSStatus s = app ? LSRegisterURL(app, true) : fnfErr;
        if (s != noErr) fprintf(stderr, "subnsub-helper-app: macOS did not take the app (%d)\n", (int)s);
        return s == noErr ? 0 : 1;
    }

    int check = 0, own = 0, i = 1;
    if (i < argc && !strcmp(argv[i], "-check")) { check = 1; i++; }
    else if (i < argc && !strcmp(argv[i], "-own")) { own = 1; i++; }
    if (i >= argc || argv[i][0] != '/') {
        fprintf(stderr, "subnsub-helper-app starts subnsub-helper for macOS; it has nothing to show by itself.\n");
        return 64;
    }
    char **rest = argv + i;

    OSStatus s = ours(rest[0]);
    if (s != errSecSuccess) {
        fprintf(stderr, "subnsub-helper-app: %s is not the subnsub-helper SUB&SUB signed (%d); not started\n", rest[0], (int)s);
        return 77;
    }
    if (check) return 0;

    if (own) {
        // The same process from here on, as with execv, but no longer this
        // app's in the eyes of Privacy & Security. The call has no header; a
        // macOS without it starts the helper the other way, and asks again.
        int (*disclaim)(posix_spawnattr_t *, int) =
            (int (*)(posix_spawnattr_t *, int))dlsym(RTLD_DEFAULT, "responsibility_spawnattrs_setdisclaim");
        posix_spawnattr_t attr;
        if (disclaim && posix_spawnattr_init(&attr) == 0) {
            if (posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC) == 0 && disclaim(&attr, 1) == 0)
                posix_spawn(NULL, rest[0], NULL, &attr, rest, environ);
            posix_spawnattr_destroy(&attr);
        }
    }
    execv(rest[0], rest);
    fprintf(stderr, "subnsub-helper-app: %s: %s\n", rest[0], strerror(errno));
    return 78;
}
